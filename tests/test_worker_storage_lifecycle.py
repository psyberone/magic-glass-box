from __future__ import annotations

import unittest
from unittest import mock

from magic_glass_box.db import ConcurrentUpdateError, Database
from magic_glass_box.domain import AgentProfileSpec, WorkspaceMode
from magic_glass_box.executor import WorkerStorageAuthority, WorkerStoragePlan
from magic_glass_box.worker_storage_lifecycle import (
    WorkerStorageLifecycle,
    WorkerStorageLifecycleError,
)

RESERVATION_ID = "wsr_" + "1" * 32
ATTEMPT_ID = "att_" + "2" * 32
MAX_BYTES = 16 * 1024 * 1024
MAX_INODES = 128


def quota_profile() -> AgentProfileSpec:
    return AgentProfileSpec.create(
        image="agent:local",
        command=("agent",),
        workspace_mode=WorkspaceMode.COPY_ON_WRITE,
        worker_storage={"max_bytes": MAX_BYTES, "max_inodes": MAX_INODES},
    )


def authority() -> WorkerStorageAuthority:
    return WorkerStorageAuthority(
        reservation_id=RESERVATION_ID,
        backend="docker_tmpfs_v1",
        max_bytes=MAX_BYTES,
        max_inodes=MAX_INODES,
    )


def plan(
    storage_authority: WorkerStorageAuthority | None = None,
) -> WorkerStoragePlan:
    return WorkerStoragePlan(
        authority=storage_authority or authority(),
        workspace_bytes=12 * 1024 * 1024,
        workspace_inodes=120,
        gateway_request_bytes=4 * 1024 * 1024,
        gateway_request_inodes=8,
        workspace_writable=True,
        uid=501,
        gid=20,
    )


def reservation(*, state: str = "reserved") -> dict[str, object]:
    return {
        "id": RESERVATION_ID,
        "backend": "docker_tmpfs_v1",
        "max_bytes": MAX_BYTES,
        "max_inodes": MAX_INODES,
        "state": state,
        "version": 1 if state == "reserved" else 2,
        "enforcement": None,
    }


def exact_evidence(**measurement: object) -> dict[str, object]:
    return {
        "backend": "docker_tmpfs_v1",
        "reservation_id": RESERVATION_ID,
        "max_bytes": MAX_BYTES,
        "max_inodes": MAX_INODES,
        "measurement": {
            "bytes": 17,
            "inodes": 3,
            "sha256": "a" * 64,
            **measurement,
        },
    }


class WorkerStorageLifecycleTests(unittest.TestCase):
    def setUp(self) -> None:
        self.database = mock.create_autospec(Database, instance=True)
        self.lifecycle = WorkerStorageLifecycle(
            self.database,
            pool_name="local-tmpfs",
        )

    def test_reservation_is_exact_and_missing_authority_fails_closed(self) -> None:
        for value in ("", 1):
            with (
                self.subTest(pool_name=value),
                self.assertRaisesRegex(WorkerStorageLifecycleError, "pool name"),
            ):
                WorkerStorageLifecycle(  # type: ignore[arg-type]
                    self.database,
                    pool_name=value,
                )

        no_demand = AgentProfileSpec.create(
            image="agent:local",
            command=("agent",),
        )
        self.assertIsNone(self.lifecycle.reserve(ATTEMPT_ID, no_demand))
        self.database.reserve_worker_storage.assert_not_called()

        without_pool = WorkerStorageLifecycle(self.database, pool_name=None)
        with self.assertRaisesRegex(WorkerStorageLifecycleError, "no configured"):
            without_pool.reserve(ATTEMPT_ID, quota_profile())

        expected = reservation()
        self.database.reserve_worker_storage.return_value = expected
        self.assertEqual(
            self.lifecycle.reserve(ATTEMPT_ID, quota_profile()), authority()
        )
        self.database.reserve_worker_storage.assert_called_once_with(
            pool_name="local-tmpfs",
            attempt_id=ATTEMPT_ID,
            max_bytes=MAX_BYTES,
            max_inodes=MAX_INODES,
        )

        self.database.reserve_worker_storage.side_effect = RuntimeError("busy")
        with self.assertRaisesRegex(
            WorkerStorageLifecycleError, "could not be reserved"
        ):
            self.lifecycle.reserve(ATTEMPT_ID, quota_profile())

    def test_activation_binds_the_exact_plan_and_is_idempotent(self) -> None:
        other_authority = WorkerStorageAuthority(
            reservation_id="wsr_" + "3" * 32,
            backend="docker_tmpfs_v1",
            max_bytes=MAX_BYTES,
            max_inodes=MAX_INODES,
        )
        with self.assertRaisesRegex(WorkerStorageLifecycleError, "plan changed"):
            self.lifecycle.activate(
                authority(),
                plan(other_authority),
                container_id="a" * 64,
                image_id="sha256:" + "b" * 64,
            )

        reserved = reservation()
        activated = {**reserved, "state": "active", "version": 2}
        self.database.get_worker_storage_reservation.return_value = reserved
        self.database.activate_worker_storage.return_value = activated

        self.assertEqual(
            self.lifecycle.activate(
                authority(),
                plan(),
                container_id="a" * 64,
                image_id="sha256:" + "b" * 64,
            ),
            activated,
        )
        evidence = self.database.activate_worker_storage.call_args.kwargs["evidence"]
        self.assertEqual(
            evidence,
            {
                "backend": "docker_tmpfs_v1",
                "container_id": "a" * 64,
                "image_id": "sha256:" + "b" * 64,
                "reservation_id": RESERVATION_ID,
                "workspace": {
                    "max_bytes": 12 * 1024 * 1024,
                    "max_inodes": 120,
                    "writable": True,
                },
                "gateway_request": {
                    "max_bytes": 4 * 1024 * 1024,
                    "max_inodes": 8,
                },
            },
        )

        self.database.get_worker_storage_reservation.return_value = {
            **activated,
            "enforcement": evidence,
        }
        self.assertEqual(
            self.lifecycle.activate(
                authority(),
                plan(),
                container_id="a" * 64,
                image_id="sha256:" + "b" * 64,
            )["state"],
            "active",
        )
        with self.assertRaisesRegex(WorkerStorageLifecycleError, "evidence changed"):
            self.lifecycle.activate(
                authority(),
                plan(),
                container_id="c" * 64,
                image_id="sha256:" + "b" * 64,
            )

        self.database.get_worker_storage_reservation.return_value = reserved
        self.database.activate_worker_storage.reset_mock()
        networkless_plan = WorkerStoragePlan(
            authority=authority(),
            workspace_bytes=MAX_BYTES,
            workspace_inodes=MAX_INODES,
            gateway_request_bytes=0,
            gateway_request_inodes=0,
            workspace_writable=True,
            uid=501,
            gid=20,
        )
        self.lifecycle.activate(
            authority(),
            networkless_plan,
            container_id="a" * 64,
            image_id="sha256:" + "b" * 64,
        )
        self.assertIsNone(
            self.database.activate_worker_storage.call_args.kwargs["evidence"][
                "gateway_request"
            ]
        )

        self.database.get_worker_storage_reservation.return_value = {
            **activated,
            "state": "released",
        }
        with self.assertRaisesRegex(WorkerStorageLifecycleError, "not activatable"):
            self.lifecycle.activate(
                authority(),
                plan(),
                container_id="a" * 64,
                image_id="sha256:" + "b" * 64,
            )

    def test_activation_handles_only_an_identical_concurrent_winner(self) -> None:
        reserved = reservation()
        self.database.get_worker_storage_reservation.return_value = reserved
        self.database.activate_worker_storage.side_effect = ConcurrentUpdateError(
            "changed"
        )

        def activate() -> dict[str, object]:
            return self.lifecycle.activate(
                authority(),
                plan(),
                container_id="a" * 64,
                image_id="sha256:" + "b" * 64,
            )

        with self.assertRaisesRegex(
            WorkerStorageLifecycleError, "changed concurrently"
        ):
            activate()
        evidence = self.database.activate_worker_storage.call_args.kwargs["evidence"]
        self.database.get_worker_storage_reservation.assert_called_with(RESERVATION_ID)
        for refreshed in (
            {**reserved, "state": "active", "enforcement": None},
            {**reserved, "state": "reserved", "enforcement": evidence},
        ):
            with (
                self.subTest(refreshed=refreshed),
                self.assertRaisesRegex(
                    WorkerStorageLifecycleError, "changed concurrently"
                ),
            ):
                self.database.get_worker_storage_reservation.side_effect = [
                    reserved,
                    refreshed,
                ]
                activate()
        self.database.get_worker_storage_reservation.side_effect = [
            reserved,
            {**reserved, "state": "active", "enforcement": evidence},
        ]
        self.assertEqual(activate()["state"], "active")

        self.database.get_worker_storage_reservation.side_effect = RuntimeError("gone")
        with self.assertRaisesRegex(
            WorkerStorageLifecycleError, "could not be activated"
        ):
            activate()

    def test_exact_measurement_rejects_changed_or_malformed_evidence(self) -> None:
        active = reservation(state="active")
        self.assertEqual(
            self.lifecycle._exact_measurement(exact_evidence(), active),
            (17, 3),
        )
        self.assertEqual(
            self.lifecycle._exact_measurement(
                exact_evidence(bytes=0, inodes=0), active
            ),
            (0, 0),
        )
        self.assertEqual(
            self.lifecycle._exact_measurement(
                exact_evidence(bytes=MAX_BYTES, inodes=MAX_INODES), active
            ),
            (MAX_BYTES, MAX_INODES),
        )
        invalid = (
            {**exact_evidence(), "reservation_id": "wsr_" + "9" * 32},
            {**exact_evidence(), "max_bytes": MAX_BYTES - 1},
            {**exact_evidence(), "max_inodes": MAX_INODES - 1},
            {**exact_evidence(), "measurement": None},
            exact_evidence(bytes=True),
            exact_evidence(bytes="17"),
            exact_evidence(bytes=MAX_BYTES + 1),
            exact_evidence(inodes=-1),
            exact_evidence(inodes="3"),
            exact_evidence(sha256="not-a-digest"),
        )
        for evidence in invalid:
            with (
                self.subTest(evidence=evidence),
                self.assertRaises(WorkerStorageLifecycleError),
            ):
                self.lifecycle._exact_measurement(evidence, active)

    def test_release_records_exact_zero_or_conservative_measurement(self) -> None:
        self.database.find_worker_storage_reservation.return_value = None
        self.assertIsNone(
            self.lifecycle.release_attempt(
                ATTEMPT_ID,
                evidence=None,
                reason="failed",
            )
        )

        released = reservation(state="released")
        self.database.find_worker_storage_reservation.return_value = released
        self.assertIs(
            self.lifecycle.release_attempt(
                ATTEMPT_ID,
                evidence=None,
                reason="reconciled",
            ),
            released,
        )

        reserved = reservation()
        self.database.find_worker_storage_reservation.return_value = reserved
        self.database.release_worker_storage.return_value = released
        self.lifecycle.release_attempt(ATTEMPT_ID, evidence=None, reason="cancelled")
        self.database.release_worker_storage.assert_called_with(
            RESERVATION_ID,
            expected_version=1,
            measured_bytes=0,
            measured_inodes=0,
            reason="cancelled",
            measurement_kind=None,
        )

        active = reservation(state="active")
        self.database.find_worker_storage_reservation.return_value = active
        self.lifecycle.release_attempt(ATTEMPT_ID, evidence=None, reason="reconciled")
        self.database.release_worker_storage.assert_called_with(
            RESERVATION_ID,
            expected_version=2,
            measured_bytes=MAX_BYTES,
            measured_inodes=MAX_INODES,
            reason="reconciled",
            measurement_kind="upper_bound",
        )

        self.lifecycle.release_attempt(
            ATTEMPT_ID,
            evidence=exact_evidence(),
            reason="completed",
        )
        self.database.release_worker_storage.assert_called_with(
            RESERVATION_ID,
            expected_version=2,
            measured_bytes=17,
            measured_inodes=3,
            reason="completed",
            measurement_kind=None,
        )

        with self.assertRaisesRegex(WorkerStorageLifecycleError, "conservatively"):
            self.lifecycle.release_attempt(
                ATTEMPT_ID,
                evidence=exact_evidence(inodes=MAX_INODES + 1),
                reason="completed",
            )
        self.database.release_worker_storage.assert_called_with(
            RESERVATION_ID,
            expected_version=2,
            measured_bytes=MAX_BYTES,
            measured_inodes=MAX_INODES,
            reason="failed",
            measurement_kind="upper_bound",
        )

    def test_release_concurrency_and_storage_failures_are_explicit(self) -> None:
        active = reservation(state="active")
        released = reservation(state="released")
        self.database.find_worker_storage_reservation.return_value = active
        self.database.release_worker_storage.side_effect = ConcurrentUpdateError(
            "changed"
        )
        self.database.get_worker_storage_reservation.return_value = released
        self.assertEqual(
            self.lifecycle.release_attempt(
                ATTEMPT_ID,
                evidence=exact_evidence(),
                reason="completed",
            )["state"],
            "released",
        )
        self.database.get_worker_storage_reservation.assert_called_with(RESERVATION_ID)

        self.database.get_worker_storage_reservation.return_value = active
        with self.assertRaisesRegex(
            WorkerStorageLifecycleError, "changed concurrently"
        ):
            self.lifecycle.release_attempt(
                ATTEMPT_ID,
                evidence=exact_evidence(),
                reason="completed",
            )

        self.database.release_worker_storage.side_effect = RuntimeError("disk error")
        with self.assertRaisesRegex(
            WorkerStorageLifecycleError, "could not be released"
        ):
            self.lifecycle.release_attempt(
                ATTEMPT_ID,
                evidence=exact_evidence(),
                reason="completed",
            )


if __name__ == "__main__":
    unittest.main()
