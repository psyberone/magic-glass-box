from __future__ import annotations

import logging
import re
import secrets
import threading
import time
from collections.abc import Callable, Mapping, Sequence
from pathlib import Path
from typing import Any, Protocol

from .candidate_recovery import ensure_candidate_revision
from .candidates import CandidateError, CandidateManifest, GitCandidateStore
from .db import ConflictError, Database, NotFoundError, StorageError
from .domain import (
    AgentProfileSpec,
    GatewayCapability,
    NetworkMode,
    ProjectContext,
    RunState,
)
from .executor import (
    SandboxPlan,
    SandboxRequest,
    SandboxResult,
    WorkerStorageAuthority,
    WorkerStoragePlan,
)
from .gateway import GatewayEndpoint
from .results import CapturedResult, WorkspaceResultStore
from .runtime import RuntimeAdapterRegistry, default_runtime_adapters
from .workspace import PreparedWorkspace, WorkspaceManager

logger = logging.getLogger(__name__)


class RunOrchestrationError(RuntimeError):
    """A run could not advance without losing lifecycle or cleanup guarantees."""


class SandboxExecutor(Protocol):
    def execute(
        self,
        request: SandboxRequest,
        *,
        before_start: Callable[[SandboxPlan, str], None] | None = None,
        worker_storage: WorkerStorageAuthority | None = None,
    ) -> SandboxResult: ...

    def cleanup_run(self, run_id: str) -> int: ...

    def stop_run(self, run_id: str) -> int: ...

    def publish_gateway_response(
        self, container_id: str, response: bytes, marker: bytes
    ) -> None: ...


class RunWorkspaceManager(Protocol):
    def prepare(
        self, run_id: str, repository: Path, revision: str | None
    ) -> PreparedWorkspace: ...

    def cleanup(self, run_id: str) -> bool: ...

    def locate(self, run_id: str) -> Path | None: ...


class RunGatewayManager(Protocol):
    def open(
        self,
        run_id: str,
        *,
        capabilities: Sequence[GatewayCapability],
        credential_names: Sequence[str],
    ) -> GatewayEndpoint: ...

    def cleanup(self, run_id: str) -> bool: ...

    def attach_delivery(
        self,
        run_id: str,
        delivery: Callable[[bytes, bytes], None],
    ) -> None: ...


class RunResultStore(Protocol):
    def stage(
        self,
        attempt_id: str,
        workspace: Path,
        source_revision: str,
        *,
        gitlinks: Sequence[str] = (),
    ) -> None: ...

    def capture(self, attempt_id: str, workspace: Path) -> CapturedResult: ...

    def apply(
        self,
        attempt_id: str,
        repository: Path,
        *,
        expected_digest: str | None = None,
    ) -> dict[str, Any]: ...

    def discard_stage(self, attempt_id: str) -> bool: ...


class CandidateReviewWorkspaceProvider(Protocol):
    def prepare(self, run_id: str, policy_id: str) -> PreparedWorkspace: ...

    def prepare_candidate(
        self, run_id: str, candidate_id: str
    ) -> PreparedWorkspace: ...


class RunWorkerStorageLifecycle(Protocol):
    def reserve(
        self, attempt_id: str, profile: AgentProfileSpec
    ) -> WorkerStorageAuthority | None: ...

    def activate(
        self,
        authority: WorkerStorageAuthority,
        plan: WorkerStoragePlan,
        *,
        container_id: str,
        image_id: str,
    ) -> dict[str, Any]: ...

    def release_attempt(
        self,
        attempt_id: str,
        *,
        evidence: Mapping[str, object] | None,
        reason: str,
    ) -> dict[str, Any] | None: ...


class CandidateReviewWorkspaces:
    """Recover and materialize an exact private candidate bound to a run."""

    def __init__(
        self,
        database: Database,
        workspaces: WorkspaceManager,
        result_store: WorkspaceResultStore,
        candidate_store: GitCandidateStore,
    ):
        self.database = database
        self.workspaces = workspaces
        self.result_store = result_store
        self.candidate_store = candidate_store

    def prepare(self, run_id: str, policy_id: str) -> PreparedWorkspace:
        revision = self.database.get_gate_revision(policy_id)
        try:
            manifest = CandidateManifest.from_mapping(revision["manifest"])
        except (CandidateError, TypeError) as exc:
            raise RunOrchestrationError(
                "candidate-backed run has invalid durable identity"
            ) from exc
        return self._prepare_manifest(
            run_id, manifest, repository_path=revision["repository_path"]
        )

    def prepare_candidate(self, run_id: str, candidate_id: str) -> PreparedWorkspace:
        candidate = self.database.get_candidate(candidate_id)
        try:
            manifest = CandidateManifest.from_mapping(candidate["manifest"])
        except (CandidateError, TypeError) as exc:
            raise RunOrchestrationError(
                "candidate-backed run has invalid durable identity"
            ) from exc
        return self._prepare_manifest(
            run_id,
            manifest,
            repository_path=self.database.get_candidate_repository_path(candidate_id),
        )

    def _prepare_manifest(
        self,
        run_id: str,
        manifest: CandidateManifest,
        *,
        repository_path: str | None,
    ) -> PreparedWorkspace:
        if repository_path is None:
            raise RunOrchestrationError(
                "candidate-backed run has no recovery repository"
            )
        try:
            ensure_candidate_revision(
                self.database,
                self.result_store,
                self.candidate_store,
                manifest,
                Path(repository_path),
            )
        except CandidateError as exc:
            raise RunOrchestrationError(
                "candidate-backed run could not recover its exact revision"
            ) from exc
        return self.workspaces.prepare_materialized(
            run_id,
            lambda destination: self.candidate_store.snapshot(manifest, destination),
        )


class _AttemptLeaseMonitor:
    def __init__(
        self,
        database: Database,
        executor: SandboxExecutor,
        *,
        attempt_id: str,
        run_id: str,
        owner_id: str,
        lease_seconds: int,
        interval: float,
    ):
        self.database = database
        self.executor = executor
        self.attempt_id = attempt_id
        self.run_id = run_id
        self.owner_id = owner_id
        self.lease_seconds = lease_seconds
        self.interval = interval
        self.failure: BaseException | None = None
        self._lease_deadline = time.monotonic() + lease_seconds
        self._cancel_stopped = False
        self._closed = threading.Event()
        self._pulse_lock = threading.Lock()
        self._thread = threading.Thread(
            target=self._run,
            name=f"mgb-lease-{attempt_id}",
            daemon=True,
        )

    def start(self) -> None:
        self._thread.start()

    def _run(self) -> None:
        while not self._closed.is_set():
            try:
                self.pulse()
            except (ConflictError, NotFoundError) as exc:
                self._stop_after_failure(exc)
                return
            except StorageError as exc:
                remaining = self._lease_deadline - time.monotonic()
                if remaining <= 5.0:
                    self._stop_after_failure(exc)
                    return
                if self._closed.wait(min(1.0, self.interval, remaining - 5.0)):
                    return
                continue
            except BaseException as exc:
                self._stop_after_failure(exc)
                return
            if self._closed.wait(self.interval):
                return

    def _stop_after_failure(self, exc: BaseException) -> None:
        self.failure = exc
        try:
            self.executor.stop_run(self.run_id)
        except BaseException as stop_error:
            exc.add_note(
                "container stop after lease failure also failed: "
                f"{type(stop_error).__name__}: {stop_error}"
            )

    def pulse(self) -> None:
        with self._pulse_lock:
            renewal_started = time.monotonic()
            control = self.database.renew_run_attempt_lease(
                self.attempt_id,
                owner_id=self.owner_id,
                lease_seconds=self.lease_seconds,
            )
            self._lease_deadline = renewal_started + self.lease_seconds
            if (
                control["cancel_requested"] or control.get("pause_requested", False)
            ) and not self._cancel_stopped:
                self._cancel_stopped = self.executor.stop_run(self.run_id) > 0

    def check(self) -> None:
        if self.failure is not None:
            raise RunOrchestrationError("run attempt ownership monitor failed") from (
                self.failure
            )

    def close(self) -> None:
        self._closed.set()
        self._thread.join(timeout=10)
        if self._thread.is_alive() and self.failure is None:
            self.failure = RunOrchestrationError(
                "run attempt ownership monitor did not stop"
            )


class RunCoordinator:
    def __init__(
        self,
        database: Database,
        executor: SandboxExecutor,
        workspaces: RunWorkspaceManager,
        gateway_manager: RunGatewayManager | None,
        result_store: RunResultStore,
        *,
        orchestrator_id: str | None = None,
        lease_seconds: int = 60,
        heartbeat_interval: float = 15.0,
        runtime_adapters: RuntimeAdapterRegistry | None = None,
        candidate_workspaces: CandidateReviewWorkspaceProvider | None = None,
        worker_storage_lifecycle: RunWorkerStorageLifecycle | None = None,
    ):
        if (
            isinstance(lease_seconds, bool)
            or not isinstance(lease_seconds, int)
            or lease_seconds < 10
        ):
            raise RunOrchestrationError("lease_seconds must be at least 10")
        if (
            isinstance(heartbeat_interval, bool)
            or not isinstance(heartbeat_interval, (int, float))
            or heartbeat_interval <= 0
            or heartbeat_interval >= lease_seconds
        ):
            raise RunOrchestrationError(
                "heartbeat_interval must be positive and shorter than the lease"
            )
        self.database = database
        self.executor = executor
        self.workspaces = workspaces
        self.gateway_manager = gateway_manager
        self.result_store = result_store
        self.orchestrator_id = orchestrator_id or (
            "orchestrator-" + secrets.token_hex(16)
        )
        self.lease_seconds = lease_seconds
        self.heartbeat_interval = float(heartbeat_interval)
        self.runtime_adapters = runtime_adapters or RuntimeAdapterRegistry(
            default_runtime_adapters()
        )
        self.candidate_workspaces = candidate_workspaces
        self.worker_storage_lifecycle = worker_storage_lifecycle

    def execute(
        self,
        run_id: str,
        *,
        runtime_adapter: str | None = None,
    ) -> dict[str, Any]:
        inputs = self.database.get_run_execution(run_id)
        if inputs["state"] != RunState.QUEUED.value:
            raise RunOrchestrationError(f"run is not queued: {inputs['state']}")
        raw_profile = inputs["profile"]
        configured_adapter = (
            raw_profile.get("runtime_adapter", "command")
            if isinstance(raw_profile, Mapping)
            else "command"
        )
        adapter_name = self.runtime_adapters.require(
            runtime_adapter or configured_adapter
        )
        raw_command = (
            raw_profile.get("command", ()) if isinstance(raw_profile, Mapping) else ()
        )
        raw_provider_grant = (
            raw_profile.get("runtime_provider_grant")
            if isinstance(raw_profile, Mapping)
            else None
        )
        launch = self.runtime_adapters.launch(
            adapter_name,
            raw_command,
            provider_grant=raw_provider_grant,
        )
        try:
            attempt = self.database.begin_run_attempt(
                run_id,
                runtime_adapter=adapter_name,
                owner_id=self.orchestrator_id,
                expected_run_version=inputs["version"],
                lease_seconds=self.lease_seconds,
            )
        except Exception as exc:
            raise RunOrchestrationError(
                "run could not be claimed for execution"
            ) from exc

        monitor = _AttemptLeaseMonitor(
            self.database,
            self.executor,
            attempt_id=attempt["id"],
            run_id=run_id,
            owner_id=self.orchestrator_id,
            lease_seconds=self.lease_seconds,
            interval=self.heartbeat_interval,
        )
        monitor.start()
        running_attempt: dict[str, Any] | None = None
        prepared: PreparedWorkspace | None = None
        started_container: tuple[SandboxPlan, str] | None = None
        storage_authority: WorkerStorageAuthority | None = None
        storage_evidence: Mapping[str, object] | None = None
        try:
            try:
                context = ProjectContext.from_mapping(inputs["context"])
                profile = AgentProfileSpec.from_mapping(inputs["profile"])
                if self.worker_storage_lifecycle is not None:
                    storage_authority = self.worker_storage_lifecycle.reserve(
                        attempt["id"], profile
                    )
                review_candidate_id = inputs["review_candidate_id"]
                change_candidate_id = inputs["change_candidate_id"]
                advisory_assignment = inputs["advisory_assignment"]
                advisory_candidate_id = (
                    None
                    if advisory_assignment is None
                    else advisory_assignment["candidate"]["id"]
                )
                candidate_ids = (
                    review_candidate_id,
                    change_candidate_id,
                    advisory_candidate_id,
                )
                if sum(value is not None for value in candidate_ids) > 1:
                    raise RunOrchestrationError(
                        "run has conflicting candidate-backed bindings"
                    )
                candidate_id = next(
                    (value for value in candidate_ids if value is not None), None
                )
                candidate_policy_id = (
                    inputs["gate_policy_id"]
                    if review_candidate_id is not None
                    else inputs["change_policy_id"]
                )
                if candidate_id is not None:
                    if self.candidate_workspaces is None:
                        raise RunOrchestrationError(
                            "candidate-backed run has no workspace provider"
                        )
                    if advisory_candidate_id is not None:
                        prepared = self.candidate_workspaces.prepare_candidate(
                            run_id, advisory_candidate_id
                        )
                    else:
                        prepared = self.candidate_workspaces.prepare(
                            run_id, candidate_policy_id
                        )
                else:
                    if context.repository_path is None:
                        raise RunOrchestrationError(
                            "pinned project context has no repository path"
                        )
                    prepared = self.workspaces.prepare(
                        run_id,
                        Path(context.repository_path),
                        inputs["source_revision"],
                    )
                self.result_store.stage(
                    attempt["id"],
                    prepared.path,
                    prepared.revision,
                    gitlinks=prepared.gitlinks,
                )
                self._apply_recovery_checkpoint(
                    attempt,
                    prepared,
                )
                gateway_directory = None
                if profile.network_mode is NetworkMode.GATEWAY_ONLY:
                    credential_names = self._gateway_credential_names(
                        profile,
                        inputs["credential_references"],
                        inputs["provider_authority_names"],
                    )
                    if self.gateway_manager is None:
                        raise RunOrchestrationError(
                            "gateway_only profile has no gateway manager"
                        )
                    endpoint = self.gateway_manager.open(
                        run_id,
                        capabilities=profile.gateway_capabilities,
                        credential_names=credential_names,
                    )
                    gateway_directory = endpoint.directory
                else:
                    if profile.credential_names:
                        raise RunOrchestrationError(
                            "named authorities require the run-scoped gateway"
                        )
                request = SandboxRequest(
                    run_id=run_id,
                    profile=profile,
                    workspace=prepared.path,
                    launch=launch,
                    credential_files={},
                    gateway_directory=gateway_directory,
                )

                def before_start(plan: SandboxPlan, container_id: str) -> None:
                    nonlocal running_attempt, started_container
                    if storage_authority is not None:
                        if (
                            self.worker_storage_lifecycle is None
                            or plan.worker_storage is None
                        ):
                            raise RunOrchestrationError(
                                "sandbox omitted admitted worker storage"
                            )
                        self.worker_storage_lifecycle.activate(
                            storage_authority,
                            plan.worker_storage,
                            container_id=container_id,
                            image_id=plan.image_id,
                        )
                    if gateway_directory is not None:
                        assert self.gateway_manager is not None
                        self.gateway_manager.attach_delivery(
                            run_id,
                            lambda response, marker: (
                                self.executor.publish_gateway_response(
                                    container_id, response, marker
                                )
                            ),
                        )
                    started_container = (plan, container_id)
                    running_attempt = self.database.start_run_attempt(
                        attempt["id"],
                        owner_id=self.orchestrator_id,
                        expected_attempt_version=attempt["version"],
                        expected_run_version=attempt["run_version"],
                        source_revision=prepared.revision,
                        container_id=container_id,
                        container_name=plan.container_name,
                        image_id=plan.image_id,
                    )

                if storage_authority is None:
                    result = self.executor.execute(
                        request,
                        before_start=before_start,
                    )
                else:
                    result = self.executor.execute(
                        request,
                        before_start=before_start,
                        worker_storage=storage_authority,
                    )
                storage_evidence = result.worker_storage_evidence
                if storage_authority is not None and storage_evidence is None:
                    raise RunOrchestrationError(
                        "sandbox omitted admitted worker storage evidence"
                    )
                if running_attempt is None or started_container is None:
                    raise RunOrchestrationError(
                        "sandbox executor returned before recording container start"
                    )
                plan, container_id = started_container
                if (
                    result.container_id != container_id
                    or result.container_name != plan.container_name
                    or result.image_id != plan.image_id
                ):
                    raise RunOrchestrationError(
                        "sandbox executor returned inconsistent container identity"
                    )
                completion = self.runtime_adapters.complete(
                    adapter_name,
                    exit_code=result.exit_code,
                    stdout=result.stdout,
                )
            except Exception as exc:
                self._abort(
                    run_id,
                    attempt["id"],
                    exc,
                    workspace=None if prepared is None else prepared.path,
                    capture_result=running_attempt is not None,
                    monitor=monitor,
                    storage_evidence=storage_evidence,
                )

            try:
                monitor.pulse()
                monitor.check()
            except Exception as exc:
                self._abort(
                    run_id,
                    attempt["id"],
                    exc,
                    workspace=prepared.path,
                    capture_result=True,
                    monitor=monitor,
                    storage_evidence=storage_evidence,
                )

            try:
                self._capture_result(attempt["id"], prepared.path)
            except Exception as exc:
                monitor.close()
                self._fail_uncaptured_attempt(
                    run_id,
                    attempt["id"],
                    interrupted=False,
                    include_executor=True,
                    capture_error_code=self._exception_code(exc),
                    storage_evidence=storage_evidence,
                )
                error = RunOrchestrationError(
                    "result capture incomplete; attempt failed without a result and "
                    "workspace retained for manual recovery"
                )
                error.add_note(f"capture failed: {type(exc).__name__}")
                raise error from exc

            try:
                monitor.check()
            except Exception as exc:
                self._abort(
                    run_id,
                    attempt["id"],
                    exc,
                    workspace=prepared.path,
                    capture_result=False,
                    monitor=monitor,
                    storage_evidence=storage_evidence,
                )

            current_attempt = self.database.get_run_attempt(attempt["id"])
            release_reason = (
                "cancelled"
                if current_attempt["cancel_requested_at"] is not None
                else "completed"
                if completion.exit_code == 0
                else "failed"
            )
            cleanup_failures = self._cleanup(
                run_id,
                storage_attempt_id=attempt["id"],
                storage_evidence=storage_evidence,
                storage_reason=release_reason,
            )
            if cleanup_failures:
                self._raise_cleanup_incomplete(cleanup_failures)
            try:
                monitor.check()
            except Exception as exc:
                self._abort(
                    run_id,
                    attempt["id"],
                    exc,
                    workspace=None,
                    capture_result=False,
                    monitor=monitor,
                    storage_evidence=storage_evidence,
                )
            monitor.close()
            try:
                monitor.check()
            except Exception as exc:
                self._abort(
                    run_id,
                    attempt["id"],
                    exc,
                    workspace=None,
                    capture_result=False,
                    monitor=monitor,
                    storage_evidence=storage_evidence,
                )

            try:
                current_attempt = self.database.get_run_attempt(running_attempt["id"])
                self.database.complete_run_attempt(
                    running_attempt["id"],
                    owner_id=self.orchestrator_id,
                    expected_attempt_version=current_attempt["version"],
                    exit_code=completion.exit_code,
                    image_id=result.image_id,
                )
            except Exception as exc:
                raise RunOrchestrationError(
                    "sandbox finished but its outcome could not be recorded"
                ) from exc
            return self.database.get_run(run_id)
        finally:
            monitor.close()

    @staticmethod
    def _gateway_credential_names(
        profile: AgentProfileSpec,
        references: object,
        provider_authorities: object,
    ) -> tuple[str, ...]:
        if not isinstance(references, Mapping):
            raise RunOrchestrationError("pinned credential references are invalid")
        if not isinstance(provider_authorities, list) or any(
            not isinstance(name, str) for name in provider_authorities
        ):
            raise RunOrchestrationError("pinned provider authorities are invalid")
        authority_names = frozenset(provider_authorities)
        for name in profile.credential_names:
            available = (
                isinstance(references.get(name), str)
                if name == "krab"
                else name in authority_names
            )
            if not available:
                raise RunOrchestrationError(
                    f"pinned profile credential is unavailable: {name}"
                )
        return profile.credential_names

    def _cleanup(
        self,
        run_id: str,
        *,
        include_executor: bool = True,
        include_gateway: bool = True,
        include_workspace: bool = True,
        storage_attempt_id: str | None = None,
        storage_evidence: Mapping[str, object] | None = None,
        storage_reason: str = "failed",
    ) -> list[BaseException]:
        failures: list[BaseException] = []
        executor_cleaned = not include_executor
        if include_executor:
            try:
                self.executor.cleanup_run(run_id)
                executor_cleaned = True
            except BaseException as exc:
                failures.append(exc)
        if include_gateway and self.gateway_manager is not None:
            try:
                self.gateway_manager.cleanup(run_id)
            except BaseException as exc:
                failures.append(exc)
        if include_workspace:
            try:
                self.workspaces.cleanup(run_id)
            except BaseException as exc:
                failures.append(exc)
        if (
            executor_cleaned
            and storage_attempt_id is not None
            and self.worker_storage_lifecycle is not None
        ):
            try:
                self.worker_storage_lifecycle.release_attempt(
                    storage_attempt_id,
                    evidence=storage_evidence,
                    reason=storage_reason,
                )
            except BaseException as exc:
                failures.append(exc)
        return failures

    @staticmethod
    def _raise_cleanup_incomplete(failures: list[BaseException]) -> None:
        error = RunOrchestrationError(
            "run cleanup incomplete; restart reconciliation is required"
        )
        for failure in failures:
            error.add_note(f"cleanup failed: {type(failure).__name__}: {failure}")
        raise error

    def _capture_result(self, attempt_id: str, workspace: Path) -> None:
        captured = self.result_store.capture(attempt_id, workspace)
        self.database.record_attempt_result(attempt_id, captured.manifest)
        self.result_store.discard_stage(attempt_id)

    def _apply_recovery_checkpoint(
        self,
        attempt: Mapping[str, Any],
        prepared: PreparedWorkspace,
    ) -> None:
        checkpoint = attempt.get("recovery_checkpoint")
        if checkpoint is None:
            return
        if not isinstance(checkpoint, Mapping):
            raise RunOrchestrationError("recovery checkpoint metadata is invalid")
        if checkpoint.get("source_revision") != prepared.revision:
            raise RunOrchestrationError(
                "recovery checkpoint source revision does not match workspace"
            )
        applied = self.result_store.apply(
            checkpoint["source_attempt_id"],
            prepared.path,
            expected_digest=checkpoint["content_sha256"],
        )
        expected = {
            "attempt_id": checkpoint["source_attempt_id"],
            "changed_bytes": checkpoint["changed_bytes"],
            "changed_paths": checkpoint["changed_paths"],
            "content_sha256": checkpoint["content_sha256"],
            "source_revision": checkpoint["source_revision"],
        }
        if not isinstance(applied, Mapping) or any(
            applied.get(key) != value for key, value in expected.items()
        ):
            raise RunOrchestrationError(
                "recovery checkpoint application returned an inconsistent receipt"
            )
        self.database.record_recovery_checkpoint_application(
            attempt["id"],
            owner_id=self.orchestrator_id,
        )

    def _fail_uncaptured_attempt(
        self,
        run_id: str,
        attempt_id: str,
        *,
        interrupted: bool,
        include_executor: bool,
        capture_error_code: str,
        storage_evidence: Mapping[str, object] | None = None,
    ) -> dict[str, Any]:
        logger.warning(
            "result capture failed run_id=%s attempt_id=%s error_code=%s",
            run_id,
            attempt_id,
            capture_error_code,
        )
        cleanup_failures = self._cleanup(
            run_id,
            include_executor=include_executor,
            include_workspace=False,
            storage_attempt_id=attempt_id,
            storage_evidence=storage_evidence,
            storage_reason="failed",
        )
        if cleanup_failures:
            error = RunOrchestrationError(
                "result capture incomplete; cleanup is required before the attempt "
                "can fail without a result"
            )
            for failure in cleanup_failures:
                error.add_note(f"cleanup failed: {type(failure).__name__}: {failure}")
            raise error
        attempt = self.database.get_run_attempt(attempt_id)
        if attempt["state"] not in {"preparing", "running"}:
            return attempt
        return self.database.fail_run_attempt(
            attempt_id,
            owner_id=self.orchestrator_id,
            expected_attempt_version=attempt["version"],
            reason=(
                f"result capture failed ({capture_error_code}); "
                "workspace retained for manual recovery"
            ),
            interrupted=interrupted,
        )

    def _abort(
        self,
        run_id: str,
        attempt_id: str,
        cause: Exception,
        *,
        workspace: Path | None,
        capture_result: bool,
        monitor: _AttemptLeaseMonitor,
        storage_evidence: Mapping[str, object] | None = None,
    ) -> None:
        if workspace is not None:
            try:
                if capture_result:
                    self._capture_result(attempt_id, workspace)
                else:
                    self.result_store.discard_stage(attempt_id)
            except Exception as exc:
                monitor.close()
                self._fail_uncaptured_attempt(
                    run_id,
                    attempt_id,
                    interrupted=False,
                    include_executor=True,
                    capture_error_code=self._exception_code(exc),
                    storage_evidence=storage_evidence,
                )
                error = RunOrchestrationError(
                    "result capture incomplete; attempt failed without a result and "
                    "workspace retained for manual recovery"
                    if capture_result
                    else "run cleanup incomplete; restart reconciliation is required"
                )
                error.add_note(
                    f"execution failed before cleanup: {type(cause).__name__}"
                )
                error.add_note(f"result staging failed: {type(exc).__name__}")
                raise error from exc
        current_attempt = self.database.get_run_attempt(attempt_id)
        cleanup_failures = self._cleanup(
            run_id,
            storage_attempt_id=attempt_id,
            storage_evidence=storage_evidence,
            storage_reason=(
                "cancelled"
                if current_attempt["cancel_requested_at"] is not None
                else "failed"
            ),
        )
        if cleanup_failures:
            try:
                self._raise_cleanup_incomplete(cleanup_failures)
            except RunOrchestrationError as error:
                raise error from cause
        monitor.close()
        attempt = self.database.get_run_attempt(attempt_id)
        if attempt["state"] in {
            "preparing",
            "running",
        }:
            try:
                self.database.fail_run_attempt(
                    attempt_id,
                    owner_id=self.orchestrator_id,
                    expected_attempt_version=attempt["version"],
                    reason=f"execution failed: {type(cause).__name__}",
                )
            except Exception as exc:
                raise RunOrchestrationError(
                    "execution failed and its terminal state could not be recorded"
                ) from exc
        raise RunOrchestrationError("run execution failed") from cause

    def reconcile(self, run_id: str | None = None) -> list[dict[str, Any]]:
        only_run_id = run_id
        reconciled: list[dict[str, Any]] = []
        failures: list[tuple[str, BaseException]] = []
        for candidate in self.database.list_expired_run_attempts():
            if only_run_id is not None and candidate["run_id"] != only_run_id:
                continue
            run_id = candidate["run_id"]
            try:
                active_attempt = self.database.claim_expired_run_attempt(
                    candidate["id"],
                    owner_id=self.orchestrator_id,
                    lease_seconds=self.lease_seconds,
                )
            except ConflictError:
                continue
            try:
                removed = self._cleanup(
                    run_id,
                    include_gateway=False,
                    include_workspace=False,
                    storage_attempt_id=active_attempt["id"],
                    storage_reason="reconciled",
                )
                if removed:
                    failures.extend((run_id, failure) for failure in removed)
                    continue
                workspace = self.workspaces.locate(run_id)
                if (
                    active_attempt["state"] == "running"
                    and active_attempt["result"] is None
                    and workspace is not None
                ):
                    try:
                        self._capture_result(active_attempt["id"], workspace)
                    except Exception as exc:
                        self._fail_uncaptured_attempt(
                            run_id,
                            active_attempt["id"],
                            interrupted=True,
                            include_executor=False,
                            capture_error_code=self._exception_code(exc),
                        )
                        current = self.database.get_run(run_id)
                        if current["state"] in {
                            RunState.FAILED.value,
                            RunState.CANCELLED.value,
                        }:
                            reconciled.append(current)
                        continue
                else:
                    self.result_store.discard_stage(active_attempt["id"])
                cleanup_failures = self._cleanup(run_id, include_executor=False)
                if cleanup_failures:
                    failures.extend((run_id, failure) for failure in cleanup_failures)
                    continue
                refreshed = self.database.get_run_attempt(active_attempt["id"])
                self.database.fail_run_attempt(
                    refreshed["id"],
                    owner_id=self.orchestrator_id,
                    expected_attempt_version=refreshed["version"],
                    reason="orchestrator ownership lease expired",
                    interrupted=True,
                )
                current = self.database.get_run(run_id)
                if current["state"] in {
                    RunState.FAILED.value,
                    RunState.CANCELLED.value,
                }:
                    reconciled.append(current)
            except Exception as exc:
                failures.append((run_id, exc))

        for candidate in self.database.iter_active_runs():
            if only_run_id is not None and candidate["id"] != only_run_id:
                continue
            if candidate["state"] not in {
                RunState.PREPARING.value,
                RunState.RUNNING.value,
            } or any(
                attempt["state"] in {"preparing", "running"}
                for attempt in candidate["attempts"]
            ):
                continue
            run_id = candidate["id"]
            cleanup_failures = self._cleanup(run_id)
            if cleanup_failures:
                failures.extend((run_id, failure) for failure in cleanup_failures)
                continue
            try:
                reconciled.append(
                    self.database.transition_run(
                        run_id,
                        target=RunState.FAILED,
                        expected_version=candidate["version"],
                        reason="orphaned run has no active attempt",
                        metadata={"reconciled": True},
                    )
                )
            except Exception as exc:
                failures.append((run_id, exc))
        if failures:
            affected = len({item[0] for item in failures})
            error = RunOrchestrationError(
                f"reconciliation incomplete for {affected} run(s)"
            )
            for run_id, failure in failures:
                error.add_note(f"{run_id}: {type(failure).__name__}: {failure}")
            raise error
        return reconciled

    @staticmethod
    def _exception_code(exc: BaseException) -> str:
        name = re.sub(r"[^A-Za-z0-9_.-]", "", type(exc).__name__)
        if not name or not name[0].isalpha():
            return "RunOperationError"
        return name[:128]
