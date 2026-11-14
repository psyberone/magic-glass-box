from __future__ import annotations

import json
import sqlite3
from collections.abc import Mapping
from typing import Any

from ..domain import (
    MAX_WORKER_STORAGE_BYTES,
    MAX_WORKER_STORAGE_INODES,
    MIN_WORKER_STORAGE_BYTES,
    MIN_WORKER_STORAGE_INODES,
    ValidationError,
    WorkerStorageSpec,
    canonical_json,
    content_sha256,
    require_string,
    validate_name,
)
from .errors import ConcurrentUpdateError, ConflictError, NotFoundError

MAX_POOL_BYTES = MAX_WORKER_STORAGE_BYTES * 1024
MAX_POOL_INODES = MAX_WORKER_STORAGE_INODES * 1000
MAX_ENFORCEMENT_EVIDENCE_BYTES = 16 * 1024
WORKER_STORAGE_BACKENDS = frozenset({"docker_tmpfs_v1"})
WORKER_STORAGE_RELEASE_REASONS = frozenset(
    {"completed", "failed", "cancelled", "reconciled"}
)


def _positive_version(value: object, *, field: str) -> int:
    if isinstance(value, bool) or not isinstance(value, int) or value < 1:
        raise ValidationError(f"{field} must be a positive integer")
    return value


def _measurement(value: object, *, field: str, maximum: int) -> int:
    if (
        isinstance(value, bool)
        or not isinstance(value, int)
        or value < 0
        or value > maximum
    ):
        raise ConflictError(f"worker storage {field} measurement is outside authority")
    return value


class WorkerStorage:
    """Persist quota-pool authority and per-attempt storage reservations."""

    @staticmethod
    def _pool_capacity(value: object, *, field: str, minimum: int, maximum: int) -> int:
        if (
            isinstance(value, bool)
            or not isinstance(value, int)
            or value < minimum
            or value > maximum
        ):
            raise ValidationError(f"{field} must be between {minimum} and {maximum}")
        return value

    def create_worker_storage_pool(
        self,
        name: str,
        *,
        backend: str,
        capacity_bytes: int,
        capacity_inodes: int,
        created_by: str,
    ) -> dict[str, Any]:
        name = validate_name(name, field="worker storage pool name")
        if not isinstance(backend, str) or backend not in WORKER_STORAGE_BACKENDS:
            raise ValidationError("worker storage backend is unsupported")
        capacity_bytes = self._pool_capacity(
            capacity_bytes,
            field="capacity_bytes",
            minimum=MIN_WORKER_STORAGE_BYTES,
            maximum=MAX_POOL_BYTES,
        )
        capacity_inodes = self._pool_capacity(
            capacity_inodes,
            field="capacity_inodes",
            minimum=MIN_WORKER_STORAGE_INODES,
            maximum=MAX_POOL_INODES,
        )
        pool_id = self.new_id("wsp")
        now = self.now()
        try:
            with self._connection() as connection:
                connection.execute("BEGIN IMMEDIATE")
                self._active_user(
                    connection, created_by, role="worker storage pool creator"
                )
                connection.execute(
                    "INSERT INTO worker_storage_pools "
                    "(id, name, backend, capacity_bytes, capacity_inodes, state, "
                    "version, created_by, created_at, updated_at) "
                    "VALUES (?, ?, ?, ?, ?, 'active', 1, ?, ?, ?)",
                    (
                        pool_id,
                        name,
                        backend,
                        capacity_bytes,
                        capacity_inodes,
                        created_by,
                        now,
                        now,
                    ),
                )
                metadata = canonical_json(
                    {
                        "backend": backend,
                        "capacity_bytes": capacity_bytes,
                        "capacity_inodes": capacity_inodes,
                        "created_by": created_by,
                    }
                )
                connection.execute(
                    "INSERT INTO worker_storage_pool_events "
                    "(pool_id, sequence, kind, metadata_json, created_at) "
                    "VALUES (?, 1, 'registered', ?, ?)",
                    (pool_id, metadata, now),
                )
                connection.commit()
        except sqlite3.IntegrityError as exc:
            raise ConflictError(
                "worker storage pool already exists or is invalid"
            ) from exc
        return self.get_worker_storage_pool(name)

    def get_worker_storage_pool(self, name: str) -> dict[str, Any]:
        name = validate_name(name, field="worker storage pool name")
        with self._connection() as connection:
            row = connection.execute(
                "SELECT p.id, p.name, p.backend, p.capacity_bytes, "
                "p.capacity_inodes, p.state, p.version, p.created_by, "
                "p.revoked_by, p.created_at, p.updated_at, p.revoked_at, "
                "COALESCE(SUM(CASE WHEN r.state IN ('reserved', 'active') "
                "THEN r.max_bytes ELSE 0 END), 0) AS reserved_bytes, "
                "COALESCE(SUM(CASE WHEN r.state IN ('reserved', 'active') "
                "THEN r.max_inodes ELSE 0 END), 0) AS reserved_inodes "
                "FROM worker_storage_pools p "
                "LEFT JOIN worker_storage_reservations r ON r.pool_id = p.id "
                "WHERE p.name = ? GROUP BY p.id",
                (name,),
            ).fetchone()
        if row is None:
            raise NotFoundError(f"worker storage pool not found: {name}")
        return dict(row)

    def revoke_worker_storage_pool(
        self,
        name: str,
        *,
        expected_version: int,
        revoked_by: str,
    ) -> dict[str, Any]:
        name = validate_name(name, field="worker storage pool name")
        expected_version = _positive_version(expected_version, field="expected_version")
        now = self.now()
        with self._connection() as connection:
            try:
                connection.execute("BEGIN IMMEDIATE")
                self._active_user(
                    connection, revoked_by, role="worker storage pool revoker"
                )
                pool = connection.execute(
                    "SELECT id, state, version FROM worker_storage_pools "
                    "WHERE name = ?",
                    (name,),
                ).fetchone()
                if pool is None:
                    raise NotFoundError(f"worker storage pool not found: {name}")
                if pool["version"] != expected_version:
                    raise ConcurrentUpdateError(
                        "worker storage pool version is "
                        f"{pool['version']}, expected {expected_version}"
                    )
                if pool["state"] != "active":
                    raise ConflictError("worker storage pool is not active")
                in_use = connection.execute(
                    "SELECT 1 FROM worker_storage_reservations "
                    "WHERE pool_id = ? AND state IN ('reserved', 'active') LIMIT 1",
                    (pool["id"],),
                ).fetchone()
                if in_use is not None:
                    raise ConflictError("worker storage pool has live reservations")
                next_version = expected_version + 1
                cursor = connection.execute(
                    "UPDATE worker_storage_pools SET state = 'revoked', version = ?, "
                    "revoked_by = ?, revoked_at = ?, updated_at = ? "
                    "WHERE id = ? AND version = ?",
                    (
                        next_version,
                        revoked_by,
                        now,
                        now,
                        pool["id"],
                        expected_version,
                    ),
                )
                if cursor.rowcount != 1:
                    raise ConcurrentUpdateError(
                        "worker storage pool changed concurrently"
                    )
                metadata = canonical_json({"revoked_by": revoked_by})
                connection.execute(
                    "INSERT INTO worker_storage_pool_events "
                    "(pool_id, sequence, kind, metadata_json, created_at) "
                    "VALUES (?, ?, 'revoked', ?, ?)",
                    (pool["id"], next_version, metadata, now),
                )
                connection.commit()
            except (NotFoundError, ConcurrentUpdateError, ConflictError):
                connection.rollback()
                raise
        return self.get_worker_storage_pool(name)

    def list_worker_storage_pool_events(self, pool_id: str) -> list[dict[str, Any]]:
        pool_id = require_string(pool_id, field="pool_id", max_bytes=64)
        with self._connection() as connection:
            exists = connection.execute(
                "SELECT 1 FROM worker_storage_pools WHERE id = ?", (pool_id,)
            ).fetchone()
            if exists is None:
                raise NotFoundError(f"worker storage pool not found: {pool_id}")
            rows = connection.execute(
                "SELECT sequence, kind, metadata_json, created_at "
                "FROM worker_storage_pool_events WHERE pool_id = ? ORDER BY sequence",
                (pool_id,),
            ).fetchall()
        return [
            {
                "sequence": row["sequence"],
                "kind": row["kind"],
                "metadata": json.loads(row["metadata_json"]),
                "created_at": row["created_at"],
            }
            for row in rows
        ]

    def list_worker_storage_pools(self) -> list[dict[str, Any]]:
        with self._connection() as connection:
            names = [
                row["name"]
                for row in connection.execute(
                    "SELECT name FROM worker_storage_pools ORDER BY name"
                ).fetchall()
            ]
        return [self.get_worker_storage_pool(name) for name in names]

    @staticmethod
    def _reservation_row(
        connection: sqlite3.Connection, reservation_id: str
    ) -> sqlite3.Row | None:
        return connection.execute(
            "SELECT r.id, r.pool_id, p.name AS pool_name, p.backend, "
            "r.attempt_id, a.run_id, r.max_bytes, r.max_inodes, r.state, "
            "r.version, r.enforcement_json, r.enforcement_sha256, "
            "r.measured_bytes, r.measured_inodes, r.release_reason, "
            "r.created_at, r.activated_at, r.released_at "
            "FROM worker_storage_reservations r "
            "JOIN worker_storage_pools p ON p.id = r.pool_id "
            "JOIN run_attempts a ON a.id = r.attempt_id WHERE r.id = ?",
            (reservation_id,),
        ).fetchone()

    @staticmethod
    def _reservation_dict(row: sqlite3.Row) -> dict[str, Any]:
        result = dict(row)
        raw = result.pop("enforcement_json")
        result["enforcement"] = None if raw is None else json.loads(raw)
        return result

    def get_worker_storage_reservation(self, reservation_id: str) -> dict[str, Any]:
        reservation_id = require_string(
            reservation_id, field="reservation_id", max_bytes=64
        )
        with self._connection() as connection:
            row = self._reservation_row(connection, reservation_id)
        if row is None:
            raise NotFoundError(
                f"worker storage reservation not found: {reservation_id}"
            )
        return self._reservation_dict(row)

    def find_worker_storage_reservation(self, attempt_id: str) -> dict[str, Any] | None:
        attempt_id = require_string(attempt_id, field="attempt_id", max_bytes=64)
        with self._connection() as connection:
            row = connection.execute(
                "SELECT id FROM worker_storage_reservations WHERE attempt_id = ?",
                (attempt_id,),
            ).fetchone()
        return None if row is None else self.get_worker_storage_reservation(row["id"])

    def reserve_worker_storage(
        self,
        *,
        pool_name: str,
        attempt_id: str,
        max_bytes: int,
        max_inodes: int,
    ) -> dict[str, Any]:
        pool_name = validate_name(pool_name, field="worker storage pool name")
        attempt_id = require_string(attempt_id, field="attempt_id", max_bytes=64)
        demand = WorkerStorageSpec.from_mapping(
            {"max_bytes": max_bytes, "max_inodes": max_inodes}
        )
        reservation_id = self.new_id("wsr")
        now = self.now()
        with self._connection() as connection:
            try:
                connection.execute("BEGIN IMMEDIATE")
                existing = connection.execute(
                    "SELECT r.id, p.name AS pool_name, r.max_bytes, r.max_inodes, "
                    "r.state FROM worker_storage_reservations r "
                    "JOIN worker_storage_pools p ON p.id = r.pool_id "
                    "WHERE r.attempt_id = ?",
                    (attempt_id,),
                ).fetchone()
                if existing is not None:
                    if (
                        existing["state"] in {"reserved", "active"}
                        and existing["pool_name"] == pool_name
                        and existing["max_bytes"] == demand.max_bytes
                        and existing["max_inodes"] == demand.max_inodes
                    ):
                        connection.rollback()
                        return self.get_worker_storage_reservation(existing["id"])
                    raise ConflictError(
                        "run attempt already has a different worker storage reservation"
                    )
                attempt = connection.execute(
                    "SELECT state FROM run_attempts WHERE id = ?", (attempt_id,)
                ).fetchone()
                if attempt is None:
                    raise NotFoundError(f"run attempt not found: {attempt_id}")
                if attempt["state"] != "preparing":
                    raise ConflictError(
                        "worker storage can be reserved only while an attempt prepares"
                    )
                pool = connection.execute(
                    "SELECT id, backend, capacity_bytes, capacity_inodes, state "
                    "FROM worker_storage_pools WHERE name = ?",
                    (pool_name,),
                ).fetchone()
                if pool is None:
                    raise NotFoundError(f"worker storage pool not found: {pool_name}")
                if pool["state"] != "active":
                    raise ConflictError("worker storage pool is not active")
                used = connection.execute(
                    "SELECT COALESCE(SUM(max_bytes), 0) AS bytes, "
                    "COALESCE(SUM(max_inodes), 0) AS inodes "
                    "FROM worker_storage_reservations "
                    "WHERE pool_id = ? AND state IN ('reserved', 'active')",
                    (pool["id"],),
                ).fetchone()
                if (
                    used["bytes"] + demand.max_bytes > pool["capacity_bytes"]
                    or used["inodes"] + demand.max_inodes > pool["capacity_inodes"]
                ):
                    raise ConflictError("worker storage pool capacity is exhausted")
                connection.execute(
                    "INSERT INTO worker_storage_reservations "
                    "(id, pool_id, attempt_id, max_bytes, max_inodes, state, "
                    "version, created_at) VALUES (?, ?, ?, ?, ?, 'reserved', 1, ?)",
                    (
                        reservation_id,
                        pool["id"],
                        attempt_id,
                        demand.max_bytes,
                        demand.max_inodes,
                        now,
                    ),
                )
                metadata = canonical_json(
                    {
                        "backend": pool["backend"],
                        "max_bytes": demand.max_bytes,
                        "max_inodes": demand.max_inodes,
                        "pool_name": pool_name,
                    }
                )
                connection.execute(
                    "INSERT INTO worker_storage_reservation_events "
                    "(reservation_id, sequence, kind, metadata_json, created_at) "
                    "VALUES (?, 1, 'reserved', ?, ?)",
                    (reservation_id, metadata, now),
                )
                connection.commit()
            except (NotFoundError, ConflictError):
                connection.rollback()
                raise
        return self.get_worker_storage_reservation(reservation_id)

    def activate_worker_storage(
        self,
        reservation_id: str,
        *,
        expected_version: int,
        evidence: Mapping[str, Any],
    ) -> dict[str, Any]:
        reservation_id = require_string(
            reservation_id, field="reservation_id", max_bytes=64
        )
        expected_version = _positive_version(expected_version, field="expected_version")
        if not isinstance(evidence, dict) or not evidence:
            raise ValidationError(
                "worker storage enforcement evidence must be an object"
            )
        encoded = canonical_json(evidence)
        if len(encoded.encode("utf-8")) > MAX_ENFORCEMENT_EVIDENCE_BYTES:
            raise ValidationError("worker storage enforcement evidence is too large")
        now = self.now()
        with self._connection() as connection:
            try:
                connection.execute("BEGIN IMMEDIATE")
                row = self._reservation_row(connection, reservation_id)
                if row is None:
                    raise NotFoundError(
                        f"worker storage reservation not found: {reservation_id}"
                    )
                if row["version"] != expected_version:
                    raise ConcurrentUpdateError(
                        "worker storage reservation version is "
                        f"{row['version']}, expected {expected_version}"
                    )
                if row["state"] != "reserved":
                    raise ConflictError("worker storage reservation is not reserved")
                if evidence.get("backend") != row["backend"]:
                    raise ConflictError("worker storage enforcement backend changed")
                next_version = expected_version + 1
                cursor = connection.execute(
                    "UPDATE worker_storage_reservations SET state = 'active', "
                    "version = ?, enforcement_json = ?, enforcement_sha256 = ?, "
                    "activated_at = ? WHERE id = ? AND version = ?",
                    (
                        next_version,
                        encoded,
                        content_sha256(encoded),
                        now,
                        reservation_id,
                        expected_version,
                    ),
                )
                if cursor.rowcount != 1:
                    raise ConcurrentUpdateError(
                        "worker storage reservation changed concurrently"
                    )
                connection.execute(
                    "INSERT INTO worker_storage_reservation_events "
                    "(reservation_id, sequence, kind, metadata_json, created_at) "
                    "VALUES (?, ?, 'activated', ?, ?)",
                    (reservation_id, next_version, encoded, now),
                )
                connection.commit()
            except (NotFoundError, ConcurrentUpdateError, ConflictError):
                connection.rollback()
                raise
        return self.get_worker_storage_reservation(reservation_id)

    def release_worker_storage(
        self,
        reservation_id: str,
        *,
        expected_version: int,
        measured_bytes: int,
        measured_inodes: int,
        reason: str,
        measurement_kind: str | None = None,
    ) -> dict[str, Any]:
        reservation_id = require_string(
            reservation_id, field="reservation_id", max_bytes=64
        )
        expected_version = _positive_version(expected_version, field="expected_version")
        if not isinstance(reason, str) or reason not in WORKER_STORAGE_RELEASE_REASONS:
            raise ValidationError("worker storage release reason is invalid")
        if measurement_kind not in {None, "upper_bound"}:
            raise ValidationError("worker storage measurement kind is invalid")
        now = self.now()
        with self._connection() as connection:
            try:
                connection.execute("BEGIN IMMEDIATE")
                row = self._reservation_row(connection, reservation_id)
                if row is None:
                    raise NotFoundError(
                        f"worker storage reservation not found: {reservation_id}"
                    )
                if row["version"] != expected_version:
                    raise ConcurrentUpdateError(
                        "worker storage reservation version is "
                        f"{row['version']}, expected {expected_version}"
                    )
                if row["state"] not in {"reserved", "active"}:
                    raise ConflictError("worker storage reservation is not releasable")
                measured_bytes = _measurement(
                    measured_bytes,
                    field="byte",
                    maximum=row["max_bytes"],
                )
                measured_inodes = _measurement(
                    measured_inodes,
                    field="inode",
                    maximum=row["max_inodes"],
                )
                if row["state"] == "reserved" and (
                    measured_bytes != 0 or measured_inodes != 0
                ):
                    raise ConflictError(
                        "unactivated worker storage must have a zero measurement"
                    )
                next_version = expected_version + 1
                cursor = connection.execute(
                    "UPDATE worker_storage_reservations SET state = 'released', "
                    "version = ?, measured_bytes = ?, measured_inodes = ?, "
                    "release_reason = ?, released_at = ? "
                    "WHERE id = ? AND version = ?",
                    (
                        next_version,
                        measured_bytes,
                        measured_inodes,
                        reason,
                        now,
                        reservation_id,
                        expected_version,
                    ),
                )
                if cursor.rowcount != 1:
                    raise ConcurrentUpdateError(
                        "worker storage reservation changed concurrently"
                    )
                metadata = canonical_json(
                    {
                        "measured_bytes": measured_bytes,
                        "measured_inodes": measured_inodes,
                        "reason": reason,
                    }
                    | (
                        {}
                        if measurement_kind is None
                        else {"measurement_kind": measurement_kind}
                    )
                )
                connection.execute(
                    "INSERT INTO worker_storage_reservation_events "
                    "(reservation_id, sequence, kind, metadata_json, created_at) "
                    "VALUES (?, ?, 'released', ?, ?)",
                    (reservation_id, next_version, metadata, now),
                )
                connection.commit()
            except (NotFoundError, ConcurrentUpdateError, ConflictError):
                connection.rollback()
                raise
        return self.get_worker_storage_reservation(reservation_id)

    def list_worker_storage_events(self, reservation_id: str) -> list[dict[str, Any]]:
        reservation_id = require_string(
            reservation_id, field="reservation_id", max_bytes=64
        )
        with self._connection() as connection:
            exists = connection.execute(
                "SELECT 1 FROM worker_storage_reservations WHERE id = ?",
                (reservation_id,),
            ).fetchone()
            if exists is None:
                raise NotFoundError(
                    f"worker storage reservation not found: {reservation_id}"
                )
            rows = connection.execute(
                "SELECT sequence, kind, metadata_json, created_at "
                "FROM worker_storage_reservation_events "
                "WHERE reservation_id = ? ORDER BY sequence",
                (reservation_id,),
            ).fetchall()
        return [
            {
                "sequence": row["sequence"],
                "kind": row["kind"],
                "metadata": json.loads(row["metadata_json"]),
                "created_at": row["created_at"],
            }
            for row in rows
        ]
