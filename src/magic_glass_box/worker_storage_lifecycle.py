from __future__ import annotations

import re
from collections.abc import Mapping
from typing import Any

from .db import ConcurrentUpdateError, Database
from .domain import AgentProfileSpec
from .executor import WorkerStorageAuthority, WorkerStoragePlan

SHA256_RE = re.compile(r"^[0-9a-f]{64}$")


class WorkerStorageLifecycleError(RuntimeError):
    """A durable storage reservation could not follow its worker safely."""


class WorkerStorageLifecycle:
    """Bind one deployment pool to executor storage admission and cleanup."""

    def __init__(self, database: Database, *, pool_name: str | None):
        if pool_name is not None and (not isinstance(pool_name, str) or not pool_name):
            raise WorkerStorageLifecycleError("worker storage pool name is invalid")
        self.database = database
        self.pool_name = pool_name

    def reserve(
        self,
        attempt_id: str,
        profile: AgentProfileSpec,
    ) -> WorkerStorageAuthority | None:
        demand = profile.worker_storage
        if demand is None:
            return None
        if self.pool_name is None:
            raise WorkerStorageLifecycleError(
                "worker storage demand has no configured enforcement pool"
            )
        try:
            reservation = self.database.reserve_worker_storage(
                pool_name=self.pool_name,
                attempt_id=attempt_id,
                max_bytes=demand.max_bytes,
                max_inodes=demand.max_inodes,
            )
            return WorkerStorageAuthority(
                reservation_id=reservation["id"],
                backend=reservation["backend"],
                max_bytes=reservation["max_bytes"],
                max_inodes=reservation["max_inodes"],
            )
        except Exception as exc:
            raise WorkerStorageLifecycleError(
                "worker storage capacity could not be reserved"
            ) from exc

    def activate(
        self,
        authority: WorkerStorageAuthority,
        plan: WorkerStoragePlan,
        *,
        container_id: str,
        image_id: str,
    ) -> dict[str, Any]:
        if plan.authority != authority:
            raise WorkerStorageLifecycleError(
                "worker storage plan changed after reservation"
            )
        evidence: dict[str, object] = {
            "backend": authority.backend,
            "container_id": container_id,
            "image_id": image_id,
            "reservation_id": authority.reservation_id,
            "workspace": {
                "max_bytes": plan.workspace_bytes,
                "max_inodes": plan.workspace_inodes,
                "writable": plan.workspace_writable,
            },
            "gateway_request": (
                None
                if plan.gateway_request_inodes == 0
                else {
                    "max_bytes": plan.gateway_request_bytes,
                    "max_inodes": plan.gateway_request_inodes,
                }
            ),
        }
        try:
            reservation = self.database.get_worker_storage_reservation(
                authority.reservation_id
            )
            if reservation["state"] == "active":
                if reservation["enforcement"] != evidence:
                    raise WorkerStorageLifecycleError(
                        "worker storage activation evidence changed"
                    )
                return reservation
            if reservation["state"] != "reserved":
                raise WorkerStorageLifecycleError(
                    "worker storage reservation is not activatable"
                )
            return self.database.activate_worker_storage(
                authority.reservation_id,
                expected_version=reservation["version"],
                evidence=evidence,
            )
        except WorkerStorageLifecycleError:
            raise
        except ConcurrentUpdateError:
            refreshed = self.database.get_worker_storage_reservation(
                authority.reservation_id
            )
            if refreshed["state"] == "active" and refreshed["enforcement"] == evidence:
                return refreshed
            raise WorkerStorageLifecycleError(
                "worker storage activation changed concurrently"
            ) from None
        except Exception as exc:
            raise WorkerStorageLifecycleError(
                "worker storage reservation could not be activated"
            ) from exc

    @staticmethod
    def _exact_measurement(
        evidence: Mapping[str, object], reservation: Mapping[str, object]
    ) -> tuple[int, int]:
        if (
            evidence.get("backend") != reservation["backend"]
            or evidence.get("reservation_id") != reservation["id"]
            or evidence.get("max_bytes") != reservation["max_bytes"]
            or evidence.get("max_inodes") != reservation["max_inodes"]
        ):
            raise WorkerStorageLifecycleError(
                "worker storage result authority does not match its reservation"
            )
        measurement = evidence.get("measurement")
        if not isinstance(measurement, Mapping) or set(measurement) != {
            "bytes",
            "inodes",
            "sha256",
        }:
            raise WorkerStorageLifecycleError(
                "worker storage result measurement is invalid"
            )
        measured_bytes = measurement["bytes"]
        measured_inodes = measurement["inodes"]
        digest = measurement["sha256"]
        if (
            isinstance(measured_bytes, bool)
            or not isinstance(measured_bytes, int)
            or not 0 <= measured_bytes <= reservation["max_bytes"]
            or isinstance(measured_inodes, bool)
            or not isinstance(measured_inodes, int)
            or not 0 <= measured_inodes <= reservation["max_inodes"]
            or not isinstance(digest, str)
            or SHA256_RE.fullmatch(digest) is None
        ):
            raise WorkerStorageLifecycleError(
                "worker storage result measurement is outside its authority"
            )
        return measured_bytes, measured_inodes

    def release_attempt(
        self,
        attempt_id: str,
        *,
        evidence: Mapping[str, object] | None,
        reason: str,
    ) -> dict[str, Any] | None:
        reservation = self.database.find_worker_storage_reservation(attempt_id)
        if reservation is None or reservation["state"] == "released":
            return reservation
        measurement_kind: str | None = None
        release_reason = reason
        invalid_exact_evidence: WorkerStorageLifecycleError | None = None
        if reservation["state"] == "reserved":
            measured_bytes, measured_inodes = 0, 0
        elif evidence is None:
            measured_bytes = reservation["max_bytes"]
            measured_inodes = reservation["max_inodes"]
            measurement_kind = "upper_bound"
        else:
            try:
                measured_bytes, measured_inodes = self._exact_measurement(
                    evidence, reservation
                )
            except WorkerStorageLifecycleError as exc:
                measured_bytes = reservation["max_bytes"]
                measured_inodes = reservation["max_inodes"]
                measurement_kind = "upper_bound"
                release_reason = "failed"
                invalid_exact_evidence = exc
        try:
            released = self.database.release_worker_storage(
                reservation["id"],
                expected_version=reservation["version"],
                measured_bytes=measured_bytes,
                measured_inodes=measured_inodes,
                reason=release_reason,
                measurement_kind=measurement_kind,
            )
        except ConcurrentUpdateError:
            released = self.database.get_worker_storage_reservation(reservation["id"])
            if released["state"] != "released":
                raise WorkerStorageLifecycleError(
                    "worker storage release changed concurrently"
                ) from None
        except Exception as exc:
            raise WorkerStorageLifecycleError(
                "worker storage reservation could not be released"
            ) from exc
        if invalid_exact_evidence is not None:
            raise WorkerStorageLifecycleError(
                "worker storage released conservatively after invalid result evidence"
            ) from invalid_exact_evidence
        return released
