#!/usr/bin/env python3
"""Prove quota-backed worker storage through the real Docker lifecycle."""

from __future__ import annotations

import argparse
import json
import multiprocessing
import os
import shutil
import sqlite3
import subprocess
import tempfile
import threading
import time
from collections.abc import Sequence
from concurrent.futures import ThreadPoolExecutor
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from magic_glass_box.db import Database
from magic_glass_box.domain import (
    AgentProfileSpec,
    NetworkMode,
    ProjectContext,
    WorkItemEnvelope,
    WorkspaceMode,
)
from magic_glass_box.executor import DockerCLI, DockerExecutor
from magic_glass_box.krab import KrabIdentity
from magic_glass_box.orchestration import RunCoordinator, RunOrchestrationError
from magic_glass_box.results import WorkspaceResultStore
from magic_glass_box.worker_storage_lifecycle import WorkerStorageLifecycle
from magic_glass_box.workspace import GitSnapshotter, WorkspaceManager

MAX_BYTES = 16 * 1024 * 1024
MAX_INODES = 128
LEASE_SECONDS = 10
HEARTBEAT_SECONDS = 2.0
GIT_BINARY = shutil.which("git")


class BarrierStorageLifecycle(WorkerStorageLifecycle):
    """Line up two reservations before SQLite selects the sole winner."""

    def __init__(
        self,
        database: Database,
        *,
        pool_name: str,
        barrier: threading.Barrier,
    ):
        super().__init__(database, pool_name=pool_name)
        self.barrier = barrier

    def reserve(
        self,
        attempt_id: str,
        profile: AgentProfileSpec,
    ):
        if profile.worker_storage is not None:
            self.barrier.wait(timeout=10)
        return super().reserve(attempt_id, profile)


def _git(repository: Path, *arguments: str) -> str:
    if GIT_BINARY is None:
        raise RuntimeError("worker-storage proof requires Git")
    completed = subprocess.run(  # noqa: S603 - proof arguments are fixed internally.
        (GIT_BINARY, "-C", str(repository), *arguments),
        check=True,
        capture_output=True,
        text=True,
        timeout=30,
    )
    return completed.stdout.strip()


def _prepare_repository(root: Path) -> tuple[Path, str]:
    repository = root / "repository"
    repository.mkdir(mode=0o700)
    _git(repository, "init", "--initial-branch=main")
    _git(repository, "config", "user.name", "MGB storage proof")
    _git(repository, "config", "user.email", "storage-proof@example.invalid")
    (repository / "proof.txt").write_text("seed\n", encoding="utf-8")
    _git(repository, "add", "proof.txt")
    _git(repository, "commit", "-m", "seed storage proof")
    return repository, _git(repository, "rev-parse", "HEAD")


def _prepare_control_plane(
    database: Database,
    *,
    repository: Path,
) -> tuple[dict[str, Any], dict[str, Any]]:
    database.initialize()
    user = database.create_user("storage-proof", "Storage Proof")
    instance = database.create_krab_instance(
        "Storage Proof Krab",
        "http://127.0.0.1:18765",
    )
    identity = database.store_krab_identity(
        instance["id"],
        KrabIdentity("usr_" + "1" * 32, "storage-proof", 1),
        "file:/proof/identity.token",
        user_id=user["id"],
    )
    database.create_project(
        instance_id=instance["id"],
        krab_project_id="prj_" + "2" * 32,
        krab_project_key="storage-proof",
        display_name="Worker storage proof",
        context=ProjectContext.from_mapping(
            {
                "purpose": "Prove exact quota-backed worker storage",
                "repository_path": str(repository),
                "default_branch": "main",
            }
        ),
        created_by=user["id"],
    )
    return user, identity


def _create_run(
    database: Database,
    *,
    user: dict[str, Any],
    identity: dict[str, Any],
    image: str,
    revision: str,
    suffix: str,
    command: Sequence[str],
) -> dict[str, Any]:
    profile_name = f"Storage proof {suffix}"
    database.create_agent_profile(
        name=profile_name,
        spec=AgentProfileSpec.create(
            image=image,
            command=tuple(command),
            workspace_mode=WorkspaceMode.COPY_ON_WRITE,
            network_mode=NetworkMode.NONE,
            worker_storage={"max_bytes": MAX_BYTES, "max_inodes": MAX_INODES},
        ),
        krab_identity_id=identity["id"],
        created_by=user["id"],
    )
    work_item = database.import_work_item(
        project_key="storage-proof",
        envelope=WorkItemEnvelope.from_mapping(
            {
                "schema_version": 1,
                "source": "manual",
                "external_id": f"storage-proof-{suffix}",
                "source_updated_at": "2026-11-13T12:00:00Z",
                "title": f"Worker storage proof {suffix}",
                "brief": "Exercise one exact quota-backed worker boundary.",
            }
        ),
        imported_by=user["id"],
    )
    return database.create_run(
        project_key="storage-proof",
        profile_name=profile_name,
        work_item_id=work_item["id"],
        requested_by=user["id"],
        source_revision=revision,
    )


def _coordinator(
    database: Database,
    *,
    pool_name: str | None,
    orchestrator_id: str,
    run_timeout: float,
    lifecycle: WorkerStorageLifecycle | None = None,
) -> RunCoordinator:
    root = database.path.parent
    return RunCoordinator(
        database,
        DockerExecutor(DockerCLI(run_timeout=run_timeout)),
        WorkspaceManager(root / "workspaces", GitSnapshotter()),
        None,
        WorkspaceResultStore(root / "results"),
        worker_storage_lifecycle=(
            lifecycle
            if lifecycle is not None
            else WorkerStorageLifecycle(database, pool_name=pool_name)
        ),
        orchestrator_id=orchestrator_id,
        lease_seconds=LEASE_SECONDS,
        heartbeat_interval=HEARTBEAT_SECONDS,
    )


def _reservation(database: Database, run_id: str) -> dict[str, Any]:
    attempt = database.get_run(run_id)["attempts"][0]
    reservation = database.find_worker_storage_reservation(attempt["id"])
    if reservation is None:
        raise RuntimeError("run has no durable worker-storage reservation")
    return reservation


def _assert_released(
    database: Database,
    run_id: str,
    *,
    reason: str,
) -> dict[str, Any]:
    reservation = _reservation(database, run_id)
    if reservation["state"] != "released" or reservation["release_reason"] != reason:
        raise RuntimeError("worker-storage reservation was not released honestly")
    return reservation


def _changed_paths(run: dict[str, Any]) -> set[str]:
    result = run["attempts"][0]["result"]
    if result is None:
        return set()
    return {
        change["path"]
        for change in result["manifest"]["changes"]
        if isinstance(change, dict) and isinstance(change.get("path"), str)
    }


def _execute_crash_child(
    database_path: str,
    pool_name: str,
    run_id: str,
    run_timeout: float,
) -> None:
    database = Database(Path(database_path))
    _coordinator(
        database,
        pool_name=pool_name,
        orchestrator_id="storage-proof-crash-owner",
        run_timeout=run_timeout,
    ).execute(run_id)


def _wait_for_active_container(
    database: Database,
    engine: DockerCLI,
    run_id: str,
    *,
    timeout: float,
) -> dict[str, Any]:
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        try:
            reservation = _reservation(database, run_id)
            if reservation["state"] == "active" and engine.managed_containers(run_id):
                return reservation
        except (IndexError, RuntimeError, sqlite3.Error):
            pass
        time.sleep(0.05)
    raise RuntimeError("crash proof worker did not reach active storage")


def _wait_for_lease_expiry(database: Database, run_id: str) -> None:
    attempt = database.get_run(run_id)["attempts"][0]
    expiry = datetime.fromisoformat(attempt["lease_expires_at"])
    remaining = (expiry - datetime.now(UTC)).total_seconds() + 0.2
    if remaining > 0:
        time.sleep(remaining)


def _prove_crash_reconciliation(
    database: Database,
    *,
    pool_name: str,
    run_id: str,
    run_timeout: float,
) -> dict[str, Any]:
    process = multiprocessing.Process(
        target=_execute_crash_child,
        args=(str(database.path), pool_name, run_id, run_timeout),
        daemon=False,
    )
    engine = DockerCLI(run_timeout=run_timeout)
    process.start()
    try:
        active = _wait_for_active_container(
            database,
            engine,
            run_id,
            timeout=30,
        )
        process.kill()
        process.join(timeout=10)
        if process.is_alive():
            raise RuntimeError("crash proof coordinator could not be killed")
        if not engine.managed_containers(run_id):
            raise RuntimeError("coordinator death unexpectedly removed its container")

        live_reconciler = _coordinator(
            database,
            pool_name=None,
            orchestrator_id="storage-proof-premature-reconciler",
            run_timeout=run_timeout,
        )
        if live_reconciler.reconcile(run_id):
            raise RuntimeError("reconciliation took over a live ownership lease")
        if _reservation(database, run_id)["state"] != "active":
            raise RuntimeError("live-lease reconciliation released capacity")

        _wait_for_lease_expiry(database, run_id)
        reconciled = _coordinator(
            database,
            pool_name=None,
            orchestrator_id="storage-proof-restart",
            run_timeout=run_timeout,
        ).reconcile(run_id)
        if [run["id"] for run in reconciled] != [run_id]:
            raise RuntimeError("expired worker was not reconciled exactly once")
        if engine.managed_containers(run_id):
            raise RuntimeError("restart reconciliation left a worker container")
        released = _assert_released(database, run_id, reason="reconciled")
        event = database.list_worker_storage_events(released["id"])[-1]
        if (
            released["measured_bytes"] != released["max_bytes"]
            or released["measured_inodes"] != released["max_inodes"]
            or event["metadata"].get("measurement_kind") != "upper_bound"
        ):
            raise RuntimeError("restart reconciliation guessed an exact measurement")
        return {
            "active_reservation_id": active["id"],
            "measurement_kind": "upper_bound",
            "released_after_cleanup": True,
        }
    finally:
        if process.is_alive():
            process.kill()
            process.join(timeout=10)
        for container_id in engine.managed_containers(run_id):
            engine.remove(container_id)


def parse_args(argv: Sequence[str] | None = None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--image",
        default="magic-glass-box/runtime-proof:m19a3-dev",
        help="runtime image containing the fixed magic-glass-box-worker transport",
    )
    parser.add_argument("--run-timeout", type=float, default=90.0)
    return parser.parse_args(argv)


def main(argv: Sequence[str] | None = None) -> int:
    args = parse_args(argv)
    if not hasattr(os, "getuid") or os.getuid() <= 0 or os.getgid() <= 0:
        raise RuntimeError("worker-storage proof requires a non-root POSIX user")
    multiprocessing.set_start_method("spawn", force=True)

    with tempfile.TemporaryDirectory(
        prefix="mgb-live-worker-storage-",
        dir="/tmp",  # noqa: S108 - Docker Desktop must be able to mount the path.
    ) as temporary:
        root = Path(temporary)
        os.chmod(root, 0o700)
        repository, revision = _prepare_repository(root)
        database = Database(root / "control-plane.db")
        user, identity = _prepare_control_plane(database, repository=repository)
        main_pool = database.create_worker_storage_pool(
            "proof-main",
            backend="docker_tmpfs_v1",
            capacity_bytes=4 * MAX_BYTES,
            capacity_inodes=4 * MAX_INODES,
            created_by=user["id"],
        )

        happy = _create_run(
            database,
            user=user,
            identity=identity,
            image=args.image,
            revision=revision,
            suffix="happy",
            command=(
                "python3",
                "-c",
                (
                    "from pathlib import Path; p=Path('/workspace/proof.txt'); "
                    "p.write_text(p.read_text() + 'quota-ok\\n')"
                ),
            ),
        )
        happy_result = _coordinator(
            database,
            pool_name=main_pool["name"],
            orchestrator_id="storage-proof-happy",
            run_timeout=args.run_timeout,
        ).execute(happy["id"])
        happy_reservation = _assert_released(
            database,
            happy["id"],
            reason="completed",
        )
        if happy_result["state"] != "succeeded" or "proof.txt" not in _changed_paths(
            happy_result
        ):
            raise RuntimeError("quota-backed happy path did not retain its result")

        byte_run = _create_run(
            database,
            user=user,
            identity=identity,
            image=args.image,
            revision=revision,
            suffix="bytes",
            command=(
                "/bin/sh",
                "-c",
                (
                    "set -e; dd if=/dev/zero of=/workspace/bytes.bin "
                    "bs=1048576 count=32 status=none; "
                    "touch /workspace/byte-overflow-succeeded"
                ),
            ),
        )
        byte_result = _coordinator(
            database,
            pool_name=main_pool["name"],
            orchestrator_id="storage-proof-bytes",
            run_timeout=args.run_timeout,
        ).execute(byte_run["id"])
        byte_reservation = _assert_released(
            database,
            byte_run["id"],
            reason="failed",
        )
        if (
            byte_result["state"] != "failed"
            or "byte-overflow-succeeded" in _changed_paths(byte_result)
            or byte_reservation["measured_bytes"] > MAX_BYTES
        ):
            raise RuntimeError("byte exhaustion escaped its admitted ceiling")

        inode_run = _create_run(
            database,
            user=user,
            identity=identity,
            image=args.image,
            revision=revision,
            suffix="inodes",
            command=(
                "/bin/sh",
                "-c",
                (
                    "set -e; i=0; while [ $i -lt 256 ]; do "
                    ": > /workspace/inode-$i; i=$((i+1)); done; "
                    "touch /workspace/inode-overflow-succeeded"
                ),
            ),
        )
        inode_result = _coordinator(
            database,
            pool_name=main_pool["name"],
            orchestrator_id="storage-proof-inodes",
            run_timeout=args.run_timeout,
        ).execute(inode_run["id"])
        inode_reservation = _assert_released(
            database,
            inode_run["id"],
            reason="failed",
        )
        if (
            inode_result["state"] != "failed"
            or "inode-overflow-succeeded" in _changed_paths(inode_result)
            or inode_reservation["measured_inodes"] > MAX_INODES
        ):
            raise RuntimeError("inode exhaustion escaped its admitted ceiling")

        concurrent_pool = database.create_worker_storage_pool(
            "proof-concurrent",
            backend="docker_tmpfs_v1",
            capacity_bytes=MAX_BYTES,
            capacity_inodes=MAX_INODES,
            created_by=user["id"],
        )
        concurrent_runs = tuple(
            _create_run(
                database,
                user=user,
                identity=identity,
                image=args.image,
                revision=revision,
                suffix=f"concurrent-{index}",
                command=(
                    "/bin/sh",
                    "-c",
                    "sleep 2; printf ok > /workspace/concurrent.txt",
                ),
            )
            for index in (1, 2)
        )
        barrier = threading.Barrier(2)
        coordinators = tuple(
            _coordinator(
                database,
                pool_name=concurrent_pool["name"],
                orchestrator_id=f"storage-proof-concurrent-{index}",
                run_timeout=args.run_timeout,
                lifecycle=BarrierStorageLifecycle(
                    database,
                    pool_name=concurrent_pool["name"],
                    barrier=barrier,
                ),
            )
            for index in (1, 2)
        )

        def execute_concurrent(index: int) -> str:
            try:
                result = coordinators[index].execute(concurrent_runs[index]["id"])
            except RunOrchestrationError:
                return "capacity-refused"
            return result["state"]

        with ThreadPoolExecutor(max_workers=2) as executor:
            concurrent_outcomes = tuple(executor.map(execute_concurrent, (0, 1)))
        if sorted(concurrent_outcomes) != ["capacity-refused", "succeeded"]:
            raise RuntimeError("concurrent storage admission oversubscribed its pool")
        concurrent_current = database.get_worker_storage_pool(concurrent_pool["name"])
        if (
            concurrent_current["reserved_bytes"] != 0
            or concurrent_current["reserved_inodes"] != 0
        ):
            raise RuntimeError("concurrent proof leaked pool capacity")

        crash_pool = database.create_worker_storage_pool(
            "proof-crash",
            backend="docker_tmpfs_v1",
            capacity_bytes=MAX_BYTES,
            capacity_inodes=MAX_INODES,
            created_by=user["id"],
        )
        crash_run = _create_run(
            database,
            user=user,
            identity=identity,
            image=args.image,
            revision=revision,
            suffix="crash",
            command=(
                "/bin/sh",
                "-c",
                "printf started > /workspace/crash-started.txt; sleep 60",
            ),
        )
        crash_report = _prove_crash_reconciliation(
            database,
            pool_name=crash_pool["name"],
            run_id=crash_run["id"],
            run_timeout=args.run_timeout,
        )

        report = {
            "backend": "docker_tmpfs_v1",
            "byte_exhaustion": {
                "escaped": False,
                "measured_bytes": byte_reservation["measured_bytes"],
            },
            "concurrent_admission": {
                "outcomes": sorted(concurrent_outcomes),
                "oversubscribed": False,
            },
            "crash_reconciliation": crash_report,
            "happy_path": {
                "measured_bytes": happy_reservation["measured_bytes"],
                "measured_inodes": happy_reservation["measured_inodes"],
                "result_retained": True,
            },
            "image_id": DockerCLI().inspect_image(args.image).image_id,
            "inode_exhaustion": {
                "escaped": False,
                "measured_inodes": inode_reservation["measured_inodes"],
            },
            "status": "passed",
        }
        print(json.dumps(report, indent=2, sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
