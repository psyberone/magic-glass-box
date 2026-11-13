from __future__ import annotations

import json
import shutil
import sqlite3
import subprocess
import tempfile
import unittest
from collections.abc import Callable
from datetime import datetime, timedelta
from pathlib import Path
from unittest import mock

from magic_glass_box.candidates import CandidateError, GitCandidateStore
from magic_glass_box.control_room import ControlRoom
from magic_glass_box.db import Database
from magic_glass_box.discovery import (
    DiscoveryConfigurationSpec,
    DiscoveryRuling,
    DiscoveryTrace,
)
from magic_glass_box.discovery_director import DiscoveryDirector
from magic_glass_box.domain import (
    AgentProfileSpec,
    ProjectContext,
    ValidationError,
    WorkAssignmentSpec,
    WorkItemEnvelope,
    WorkLogEntry,
    canonical_json,
)
from magic_glass_box.executor import SandboxResult
from magic_glass_box.gates import ExactGateInputs, GatePolicyManifest
from magic_glass_box.github_provider import GitHubProvider
from magic_glass_box.integration import LandingReceiptRequest
from magic_glass_box.jira_provider import JiraProvider
from magic_glass_box.krab import KrabIdentity
from magic_glass_box.results import WorkspaceResultStore
from magic_glass_box.reviewer_measurement import (
    ReviewerMeasurement,
    ReviewerResultFieldSemantics,
    ReviewerToolObservation,
)
from magic_glass_box.service import ControlPlane
from magic_glass_box.service_sidecar import (
    ServiceOperationRequest,
    ServiceOperationResponse,
    ServiceOperationSpec,
    ServiceSidecarAmbiguousError,
    ServiceSidecarSpec,
)
from magic_glass_box.storage.errors import (
    ConcurrentUpdateError,
    ConflictError,
    NotFoundError,
)
from magic_glass_box.supervision import Supervisor
from magic_glass_box.workflow_closeout import WorkflowCloseoutDeclaration
from magic_glass_box.workflow_director import WORKFLOW_RUN_SUPERVISION, WorkflowDirector
from magic_glass_box.workflow_policy import (
    WorkflowActivationSpec,
    WorkflowPolicySpec,
)
from magic_glass_box.workflow_rounds import WorkflowRoundCause
from magic_glass_box.workflow_scope import WorkflowScopeReview
from magic_glass_box.workflows import (
    IMPLEMENTATION_TEMPLATE_REVISION,
    WorkflowConfigurationSpec,
)
from tests.test_github_provider import (
    FakeGitHubAPI,
    FakeGitPublisher,
)
from tests.test_github_provider import (
    api_response as github_api_response,
)
from tests.test_github_provider import (
    commit as github_commit,
)
from tests.test_github_provider import (
    pull as github_pull,
)
from tests.test_github_provider import (
    ref as github_ref,
)
from tests.test_github_provider import (
    sidecar_spec as github_sidecar_spec,
)
from tests.test_jira_provider import (
    FakeJiraAPI,
)
from tests.test_jira_provider import (
    api_response as jira_api_response,
)
from tests.test_jira_provider import (
    issue as jira_issue,
)
from tests.test_jira_provider import (
    sidecar_spec as jira_sidecar_spec,
)

GIT_FIXTURE_TIMEOUT_SECONDS = 30


def git(binary: Path, *arguments: str, cwd: Path) -> str:
    completed = subprocess.run(  # noqa: S603 - test-controlled Git executable
        [str(binary), *arguments],
        cwd=cwd,
        stdin=subprocess.DEVNULL,
        capture_output=True,
        check=True,
        timeout=GIT_FIXTURE_TIMEOUT_SECONDS,
    )
    return completed.stdout.decode("utf-8", "strict").strip()


class GitFixtureHelperTests(unittest.TestCase):
    def test_git_process_has_a_finite_timeout(self) -> None:
        completed = subprocess.CompletedProcess([], 0, stdout=b"")
        with mock.patch.object(subprocess, "run", return_value=completed) as run:
            git(Path("/test/git"), "status", cwd=Path("/test/repository"))

        timeout = run.call_args.kwargs["timeout"]
        self.assertIsInstance(timeout, (int, float))
        self.assertNotIsInstance(timeout, bool)
        self.assertGreater(timeout, 0)
        self.assertLessEqual(timeout, 120)


def gate_round_cause(
    *,
    policy_id: str = "gpl_" + "f" * 32,
    finding_classes: tuple[str, ...] = ("gate_error",),
) -> WorkflowRoundCause:
    return WorkflowRoundCause(
        schema_version=1,
        kind="gate_error",
        finding_classes=finding_classes,
        policy_id=policy_id,
        reviewer_run_id=None,
        reviewer_attempt_id=None,
        review_evidence_id=None,
        review_entry_id=None,
        scope_review_id=None,
        maintainer_review_id=None,
        gate_name="review_gate",
    )


class WorkflowDirectorTests(unittest.TestCase):
    def setUp(self) -> None:
        self.temporary = tempfile.TemporaryDirectory()
        self.addCleanup(self.temporary.cleanup)
        self.root = Path(self.temporary.name)
        discovered = shutil.which("git")
        if discovered is None:
            self.skipTest("Git CLI is required")
        self.git_binary = Path(discovered)
        self.repository = self.root / "source"
        self.repository.mkdir()
        git(self.git_binary, "init", "--quiet", cwd=self.repository)
        (self.repository / "feature.txt").write_text("base\n", encoding="utf-8")
        git(self.git_binary, "add", ".", cwd=self.repository)
        git(
            self.git_binary,
            "-c",
            "user.name=Test",
            "-c",
            "user.email=test@example.invalid",
            "commit",
            "--quiet",
            "-m",
            "base",
            cwd=self.repository,
        )
        self.base = git(self.git_binary, "rev-parse", "HEAD", cwd=self.repository)

        self.database = Database(self.root / "control-plane.db")
        self.database.initialize()
        self.user = self.database.create_user("operator", "Operator")
        instance = self.database.create_krab_instance("Local", "http://127.0.0.1:8765")
        self.instance = instance
        producer_identity = self.database.store_krab_identity(
            instance["id"],
            KrabIdentity("usr_" + "1" * 32, "producer", 1),
            "file:/private/producer",
            user_id=self.user["id"],
        )
        reviewer_identity = self.database.store_krab_identity(
            instance["id"],
            KrabIdentity("usr_" + "2" * 32, "reviewer", 1),
            "file:/private/reviewer",
        )
        self.project = self.database.create_project(
            instance_id=instance["id"],
            krab_project_id="prj_" + "3" * 32,
            krab_project_key="workflow-project",
            display_name="Workflow Project",
            context=ProjectContext.from_mapping(
                {
                    "purpose": "Prove restart-safe implementation workflows",
                    "repository_path": str(self.repository),
                    "default_branch": "main",
                }
            ),
            created_by=self.user["id"],
        )
        self.work_item = self.database.import_work_item(
            project_key="workflow-project",
            envelope=WorkItemEnvelope.from_mapping(
                {
                    "schema_version": 1,
                    "source": "manual",
                    "external_id": "workflow-director-1",
                    "source_updated_at": "2026-10-23T12:00:00Z",
                    "title": "Exercise one correction round",
                    "brief": "Build, review, correct, and request maintainer approval.",
                }
            ),
            imported_by=self.user["id"],
        )
        self.producer = self.database.create_agent_profile(
            name="Producer",
            spec=AgentProfileSpec.create(
                image="producer@sha256:abc",
                command=["producer", "run"],
                network_mode="gateway_only",
                workspace_mode="copy_on_write",
                gateway_capabilities=["run.describe"],
            ),
            krab_identity_id=producer_identity["id"],
            created_by=self.user["id"],
        )
        self.reviewer = self.database.create_agent_profile(
            name="Reviewer",
            spec=AgentProfileSpec.create(
                image="reviewer@sha256:def",
                command=["reviewer", "run"],
                network_mode="gateway_only",
                workspace_mode="read_only",
                gateway_capabilities=[
                    "run.describe",
                    "work.append",
                    "workflow.scope-review.submit",
                ],
            ),
            krab_identity_id=reviewer_identity["id"],
            created_by=self.user["id"],
        )
        self.configuration = self.database.create_workflow_configuration(
            project_key="workflow-project",
            name="default",
            spec=WorkflowConfigurationSpec.from_mapping(
                {
                    "schema_version": 1,
                    "review_separation": "different_profile_and_identity",
                    "maintainer_approval": True,
                    "validations": [],
                    "max_correction_rounds": 2,
                    "landing_mode": "manual",
                }
            ),
            producer_profile_name="Producer",
            reviewer_profile_name="Reviewer",
            created_by=self.user["id"],
        )
        self.execution = self.database.start_workflow_execution(
            project_key="workflow-project",
            configuration_name="default",
            work_item_id=self.work_item["id"],
            source_revision=self.base,
            expected_configuration_version=1,
            expected_context_version_id=self.project["context_version_id"],
            expected_work_item_version_id=self.work_item["work_item_version_id"],
            expected_thread_generation=1,
            expected_thread_version=1,
            idempotency_key="director-golden-path",
            requested_by=self.user["id"],
        )
        self.results = WorkspaceResultStore(self.root / "results")
        self.candidates = GitCandidateStore(
            self.root / "candidates", binary=self.git_binary
        )
        self.control = ControlPlane(self.database)
        self.workspace_sequence = 0

    def director(self) -> WorkflowDirector:
        # Most proofs have no validation gates; activated proofs install a bounded
        # fake executor with the exact configured image identity.
        return WorkflowDirector(
            self.control,
            self.results,
            self.candidates,
            getattr(self, "validation_executor", object()),  # type: ignore[arg-type]
        )

    def assert_transition_event(
        self,
        event: dict[str, object],
        *,
        kind: str,
        from_stage: str,
        to_stage: str,
        from_round: int,
        to_round: int,
        metadata: dict[str, object],
    ) -> None:
        self.assertEqual(event["kind"], kind)
        self.assertEqual(
            event["metadata"],
            {
                **metadata,
                "from_stage": from_stage,
                "to_stage": to_stage,
                "from_correction_round": from_round,
                "to_correction_round": to_round,
            },
        )

    def start_execution(
        self,
        *,
        configuration_name: str,
        external_id: str,
        spec: dict[str, object],
    ) -> dict[str, object]:
        item = self.database.import_work_item(
            project_key="workflow-project",
            envelope=WorkItemEnvelope.from_mapping(
                {
                    "schema_version": 1,
                    "source": "manual",
                    "external_id": external_id,
                    "source_updated_at": "2026-10-23T13:00:00Z",
                    "title": "Exercise a focused director boundary",
                    "brief": "Build and independently review one exact candidate.",
                }
            ),
            imported_by=self.user["id"],
        )
        self.database.create_workflow_configuration(
            project_key="workflow-project",
            name=configuration_name,
            spec=WorkflowConfigurationSpec.from_mapping(spec),
            producer_profile_name="Producer",
            reviewer_profile_name="Reviewer",
            created_by=self.user["id"],
        )
        return self.database.start_workflow_execution(
            project_key="workflow-project",
            configuration_name=configuration_name,
            work_item_id=item["id"],
            source_revision=self.base,
            expected_configuration_version=1,
            expected_context_version_id=self.project["context_version_id"],
            expected_work_item_version_id=item["work_item_version_id"],
            expected_thread_generation=1,
            expected_thread_version=1,
            idempotency_key=f"director-{external_id}",
            requested_by=self.user["id"],
        )

    def finish_run(
        self,
        run: dict[str, object],
        *,
        source_revision: str,
        before: str,
        after: str,
        review_outcome: str | None = None,
        exit_code: int = 0,
        while_running: Callable[[dict[str, object]], None] | None = None,
    ) -> dict[str, object]:
        self.workspace_sequence += 1
        owner = f"workflow-test-{self.workspace_sequence}"
        wakes = self.database.list_workflow_manual_wakes(run_id=run["id"])
        if wakes and wakes[-1]["state"] == "requested":
            self.database.acknowledge_workflow_manual_wake(
                wakes[-1]["id"],
                expected_version=wakes[-1]["version"],
                acknowledged_by=self.user["id"],
            )
        preparing = self.database.begin_run_attempt(
            run["id"],
            runtime_adapter="command",
            owner_id=owner,
            expected_run_version=run["version"],
        )
        attempt = self.database.start_run_attempt(
            preparing["id"],
            owner_id=owner,
            expected_attempt_version=preparing["version"],
            expected_run_version=preparing["run_version"],
            source_revision=source_revision,
            container_id=f"{self.workspace_sequence:x}" * 64,
            container_name=owner,
            image_id="sha256:" + f"{self.workspace_sequence:x}" * 64,
        )
        workspace = self.root / f"workspace-{self.workspace_sequence}"
        workspace.mkdir()
        (workspace / "feature.txt").write_text(before, encoding="utf-8")
        self.results.stage(attempt["id"], workspace, source_revision)
        (workspace / "feature.txt").write_text(after, encoding="utf-8")
        captured = self.results.capture(attempt["id"], workspace)
        self.database.record_attempt_result(attempt["id"], captured.manifest)
        if while_running is not None:
            while_running(attempt)
        if review_outcome is not None:
            self.control.append_work_log(
                run["id"],
                WorkLogEntry.from_mapping(
                    {
                        "schema_version": 2,
                        "kind": "review",
                        "summary": "Independent exact-head review is complete.",
                        "details": (
                            ["Preserve the compatibility behavior in a focused test."]
                            if review_outcome == "changes_requested"
                            else []
                        ),
                        "artifacts": [],
                        "related_interaction_ids": [],
                        "candidate_revision": source_revision,
                        "review_outcome": review_outcome,
                    }
                ),
                idempotency_key=f"review-verdict-{self.workspace_sequence}",
            )
        return self.database.complete_run_attempt(
            attempt["id"],
            owner_id=owner,
            expected_attempt_version=attempt["version"],
            exit_code=exit_code,
            image_id=attempt["image_id"],
        )

    def start_scoped_execution(self) -> dict[str, object]:
        item = self.database.import_work_item(
            project_key="workflow-project",
            envelope=WorkItemEnvelope.from_mapping(
                {
                    "schema_version": 1,
                    "source": "manual",
                    "external_id": "workflow-scoped-review",
                    "source_updated_at": "2026-10-25T15:00:00Z",
                    "title": "Enforce mechanically derived scope review",
                    "brief": "Discover and implement one bounded change.",
                    "acceptance_criteria": ["Preserve the exact authority boundary."],
                }
            ),
            imported_by=self.user["id"],
        )
        investigator_identity = self.database.store_krab_identity(
            self.instance["id"],
            KrabIdentity("usr_" + "8" * 32, "scope-investigator", 1),
            "file:/private/scope-investigator",
        )
        coordinator_identity = self.database.store_krab_identity(
            self.instance["id"],
            KrabIdentity("usr_" + "9" * 32, "scope-coordinator", 1),
            "file:/private/scope-coordinator",
        )
        self.database.create_agent_profile(
            name="Scope Investigator",
            spec=AgentProfileSpec.create(
                image="investigator@sha256:scope",
                command=["investigator", "run"],
                workspace_mode="read_only",
                network_mode="gateway_only",
                gateway_capabilities=[
                    "run.describe",
                    "discovery.trace.submit",
                ],
            ),
            krab_identity_id=investigator_identity["id"],
            created_by=self.user["id"],
        )
        self.database.create_agent_profile(
            name="Scope Coordinator",
            spec=AgentProfileSpec.create(
                image="coordinator@sha256:scope",
                command=["coordinator", "run"],
                workspace_mode="read_only",
                network_mode="gateway_only",
                credential_names=["krab"],
                gateway_capabilities=[
                    "run.describe",
                    "interaction.open",
                    "interaction.read",
                    "handoff.submit",
                    "discovery.ruling.submit",
                ],
            ),
            krab_identity_id=coordinator_identity["id"],
            created_by=self.user["id"],
        )
        self.database.create_discovery_configuration(
            project_key="workflow-project",
            name="scope-discovery",
            spec=DiscoveryConfigurationSpec.from_mapping(
                {
                    "schema_version": 1,
                    "max_findings": 2,
                    "max_must_items": 2,
                    "max_follow_up_proposals": 2,
                }
            ),
            investigator_profile_name="Scope Investigator",
            coordinator_profile_name="Scope Coordinator",
            created_by=self.user["id"],
        )
        discovery = self.database.start_discovery_execution(
            project_key="workflow-project",
            configuration_name="scope-discovery",
            work_item_id=item["id"],
            source_revision=self.base,
            expected_configuration_version=1,
            expected_context_version_id=self.project["context_version_id"],
            expected_work_item_version_id=item["work_item_version_id"],
            expected_thread_generation=1,
            expected_thread_version=1,
            krab_session_id="ses_" + "a" * 32,
            krab_claim_id="clm_" + "b" * 32,
            idempotency_key="scope-discovery-start",
            requested_by=self.user["id"],
        )
        discovery_director = DiscoveryDirector(self.control)
        self.assertFalse(
            discovery_director.advance(
                discovery["id"], expected_version=discovery["version"]
            )
        )
        current = self.database.get_discovery_execution(discovery["id"])
        investigator = self.database.get_run(current["runs"]["investigator"]["run_id"])
        trace = DiscoveryTrace.from_mapping(
            {
                "schema_version": 1,
                "summary": "The authority boundary is the only required scope.",
                "findings": [
                    {
                        "key": "authority-boundary",
                        "classification": "constraint",
                        "summary": "The existing boundary must remain exact.",
                        "source_refs": [{"kind": "acceptance_criterion", "index": 0}],
                        "evidence": [],
                    }
                ],
                "recommended_checks": ["Run the focused authority test."],
                "open_questions": [],
            }
        )
        self.finish_run(
            investigator,
            source_revision=self.base,
            before="base\n",
            after="base\n",
            while_running=lambda _attempt: self.control.submit_discovery_trace(
                investigator["id"],
                trace=trace,
                idempotency_key="scope-discovery-trace",
            ),
        )
        self.assertTrue(
            discovery_director.advance(
                current["id"], expected_version=current["version"]
            )
        )
        coordinate = self.database.get_discovery_execution(discovery["id"])
        self.assertFalse(
            discovery_director.advance(
                coordinate["id"], expected_version=coordinate["version"]
            )
        )
        with_coordinator = self.database.get_discovery_execution(discovery["id"])
        coordinator = self.database.get_run(
            with_coordinator["runs"]["coordinator"]["run_id"]
        )
        ruling = DiscoveryRuling.from_mapping(
            {
                "schema_version": 1,
                "disposition": "GO",
                "summary": "The exact bounded change is ready.",
                "trace_finding_keys": ["authority-boundary"],
                "interaction_id": None,
                "work_ready_brief": {
                    "objective": "Preserve the exact authority boundary.",
                    "must_items": [
                        {
                            "key": "preserve-authority",
                            "requirement": "Keep the authority boundary exact.",
                            "source_refs": [
                                {"kind": "acceptance_criterion", "index": 0}
                            ],
                            "finding_keys": ["authority-boundary"],
                        }
                    ],
                    "scope_paths": ["feature.txt"],
                    "verification_checks": ["Run the focused authority test."],
                    "non_goals": ["Do not widen provider authority."],
                    "follow_up_proposals": [],
                },
            }
        )
        self.finish_run(
            coordinator,
            source_revision=self.base,
            before="base\n",
            after="base\n",
            while_running=lambda _attempt: self.control.submit_discovery_ruling(
                coordinator["id"],
                ruling=ruling,
                idempotency_key="scope-discovery-ruling",
            ),
        )
        self.assertTrue(
            discovery_director.advance(
                with_coordinator["id"],
                expected_version=with_coordinator["version"],
            )
        )
        completion = self.database.get_discovery_execution(discovery["id"])
        self.assertTrue(
            discovery_director.advance(
                completion["id"], expected_version=completion["version"]
            )
        )
        completed = self.database.get_discovery_execution(discovery["id"])
        return self.database.start_workflow_execution(
            project_key="workflow-project",
            configuration_name="default",
            work_item_id=item["id"],
            source_revision=self.base,
            expected_configuration_version=1,
            expected_context_version_id=self.project["context_version_id"],
            expected_work_item_version_id=item["work_item_version_id"],
            expected_thread_generation=1,
            expected_thread_version=1,
            discovery_execution_id=completed["id"],
            idempotency_key="scope-implementation-start",
            requested_by=self.user["id"],
        )

    def drive_build_to_review(
        self, execution: dict[str, object], *, before: str, after: str
    ) -> tuple[dict[str, object], dict[str, object], dict[str, object]]:
        self.assertFalse(
            self.director().advance(
                execution["id"], expected_version=execution["version"]
            )
        )
        producer = self.database.find_workflow_run(
            execution["id"], execution["correction_round"], "producer"
        )
        self.assertIsNotNone(producer)
        producer_execution = self.database.get_run_execution(producer["id"])
        self.assertEqual(
            producer_execution["supervision_policy"],
            WORKFLOW_RUN_SUPERVISION.to_dict(),
        )
        self.assertFalse(
            self.director().advance(
                execution["id"], expected_version=execution["version"]
            )
        )
        self.finish_run(
            producer,
            source_revision=producer["source_revision"],
            before=before,
            after=after,
        )
        self.assertFalse(
            self.director().advance(
                execution["id"], expected_version=execution["version"]
            )
        )
        self.assertFalse(
            self.director().advance(
                execution["id"], expected_version=execution["version"]
            )
        )
        self.assertTrue(
            self.director().advance(
                execution["id"], expected_version=execution["version"]
            )
        )
        advanced = self.database.get_workflow_execution(execution["id"])
        gate = self.database.get_workflow_gate(
            execution["id"], execution["correction_round"]
        )
        reviewer = self.database.find_workflow_run(
            execution["id"], execution["correction_round"], "reviewer"
        )
        self.assertIsNotNone(gate)
        self.assertIsNotNone(reviewer)
        self.assertEqual(advanced["stage"], "review")
        reviewer_execution = self.database.get_run_execution(reviewer["id"])
        self.assertEqual(
            reviewer_execution["source_revision"],
            self.database.get_gate_policy(gate["policy_id"])["head_revision"],
        )
        self.assertEqual(
            reviewer_execution["supervision_policy"],
            WORKFLOW_RUN_SUPERVISION.to_dict(),
        )
        self.assert_transition_event(
            advanced["events"][-1],
            kind="workflow.review_started",
            from_stage="build",
            to_stage="review",
            from_round=execution["correction_round"],
            to_round=execution["correction_round"],
            metadata={
                "producer_run_id": producer["id"],
                "candidate_id": gate["candidate_id"],
                "policy_id": gate["policy_id"],
                "reviewer_run_id": reviewer["id"],
            },
        )
        self.assertFalse(
            self.director().advance(
                advanced["id"], expected_version=advanced["version"]
            )
        )
        return advanced, gate, reviewer

    def test_retry_preserves_the_directed_workflow_role(self) -> None:
        self.assertFalse(
            self.director().advance(
                self.execution["id"], expected_version=self.execution["version"]
            )
        )
        producer = self.database.find_workflow_run(self.execution["id"], 0, "producer")
        self.assertIsNotNone(producer)
        failed = self.finish_run(
            producer,
            source_revision=self.base,
            before="base\n",
            after="partial\n",
            exit_code=17,
        )

        replacement = self.database.retry_run(
            producer["id"],
            requested_by=self.user["id"],
            expected_run_version=failed["run_version"],
        )

        bound = self.database.find_workflow_run(self.execution["id"], 0, "producer")
        self.assertEqual(bound["id"], replacement["id"])

    def drive_approved_to_landing(
        self, execution: dict[str, object]
    ) -> tuple[dict[str, object], dict[str, object]]:
        review, gate, reviewer = self.drive_build_to_review(
            execution, before="base\n", after="approved\n"
        )
        policy = self.database.get_gate_policy(gate["policy_id"])
        self.finish_run(
            reviewer,
            source_revision=policy["head_revision"],
            before="approved\n",
            after="approved\n",
            review_outcome="approved",
        )
        self.assertTrue(
            self.director().advance(review["id"], expected_version=review["version"])
        )
        current = self.database.get_workflow_execution(execution["id"])
        if current["stage"] == "maintainer":
            disposition = self.control.record_maintainer_review(
                gate["policy_id"],
                review_request={
                    "schema_version": 1,
                    "decision": "approved",
                    "summary": "The exact candidate fits the project.",
                    "details": [],
                },
                recorded_by_handle="operator",
                expected_policy_revision=policy["policy_revision"],
            )
            self.assertEqual(disposition["decision"], "approved")
            self.assertTrue(
                self.director().advance(
                    current["id"], expected_version=current["version"]
                )
            )
            current = self.database.get_workflow_execution(execution["id"])
        self.assertEqual(current["stage"], "landing")
        return current, gate

    def register_provider_landing_sidecar(self) -> None:
        sidecar = ServiceSidecarSpec.from_mapping(
            {
                "schema_version": 1,
                "connector_protocol_version": 1,
                "deployment_sha256": "1" * 64,
                "transport": {
                    "kind": "unix",
                    "socket_path": str(self.root / "github.sock"),
                },
                "capabilities": [
                    {"name": "landing.invoke", "version": 1, "mode": "effect"}
                ],
                "mappings": [
                    {
                        "name": "primary",
                        "service": "github",
                        "host": "github.com",
                        "repository": "acme/widgets",
                        "account": "mgb-bot",
                        "credential_scope_sha256": "2" * 64,
                    }
                ],
                "request_bytes": 128 * 1024,
                "response_bytes": 512 * 1024,
                "timeout_ms": 30000,
                "max_concurrency": 2,
                "max_requests_per_minute": 60,
            }
        )
        self.database.register_service_sidecar(
            name="github-main", spec=sidecar, created_by=self.user["id"]
        )
        self.database.bind_project_capability(
            project_key="workflow-project",
            capability_name="landing.invoke",
            capability_version=1,
            sidecar_name="github-main",
            mapping_name="primary",
            bound_by=self.user["id"],
        )

    @staticmethod
    def provider_operation_spec(
        *,
        sidecar_name: str,
        sidecar: ServiceSidecarSpec,
        capability_name: str,
        capability_mode: str,
        idempotency_key: str,
        target: dict[str, object],
        parameters: dict[str, object],
    ) -> ServiceOperationSpec:
        return ServiceOperationSpec.from_mapping(
            {
                "schema_version": sidecar.schema_version,
                "connector_name": sidecar_name,
                "deployment_sha256": sidecar.deployment_sha256,
                "mapping": sidecar.mappings[0].to_dict(),
                "capability": {
                    "name": capability_name,
                    "version": 1,
                    "mode": capability_mode,
                },
                "idempotency_key": idempotency_key,
                "target": target,
                "parameters": parameters,
                "request_bytes": sidecar.request_bytes,
                "response_bytes": sidecar.response_bytes,
                "timeout_ms": sidecar.timeout_ms,
            }
        )

    def complete_bound_provider_operation(
        self,
        *,
        spec: ServiceOperationSpec,
        binding_id: str,
        owner_id: str,
        invoke: Callable[[ServiceOperationRequest], ServiceOperationResponse],
    ) -> dict[str, object]:
        operation = self.database.create_service_operation(
            spec=spec,
            created_by=self.user["id"],
            project_capability_binding_id=binding_id,
        )
        dispatch = self.database.begin_service_operation_attempt(
            operation["id"],
            phase="invoke",
            owner_id=owner_id,
            expected_version=operation["version"],
            lease_seconds=60,
        )
        response = invoke(ServiceOperationRequest.from_mapping(dispatch["request"]))
        return self.database.complete_service_operation_attempt(
            dispatch["attempt"]["id"],
            owner_id=owner_id,
            expected_operation_version=dispatch["operation"]["version"],
            response=response,
        )

    @staticmethod
    def scope_review(
        *,
        must_outcome: str = "passed",
        probe_key: str = "compatibility-probe",
        base_finding: str = "absent",
        head_finding: str = "absent",
    ) -> WorkflowScopeReview:
        return WorkflowScopeReview.from_mapping(
            {
                "schema_version": 1,
                "must_results": [
                    {
                        "key": "preserve-authority",
                        "outcome": must_outcome,
                        "summary": "The exact authority boundary was exercised.",
                        "evidence": ["Focused authority test result."],
                    }
                ],
                "probes": [
                    {
                        "key": probe_key,
                        "summary": "Compare compatibility behavior at base and HEAD.",
                        "base_finding": base_finding,
                        "head_finding": head_finding,
                        "evidence": ["Base and HEAD were tested independently."],
                    }
                ],
            }
        )

    def test_scoped_review_derives_regression_and_drives_correction(self) -> None:
        execution = self.start_scoped_execution()
        review_stage, gate, reviewer = self.drive_build_to_review(
            execution, before="base\n", after="candidate\n"
        )
        policy = self.database.get_gate_policy(gate["policy_id"])
        regression = self.scope_review(must_outcome="failed", head_finding="present")
        accepted: dict[str, object] = {}

        def submit_scope(_attempt: dict[str, object]) -> None:
            wrong_keys = WorkflowScopeReview.from_mapping(
                {
                    **regression.to_dict(),
                    "must_results": [
                        {
                            **regression.to_dict()["must_results"][0],
                            "key": "invented-must",
                        }
                    ],
                }
            )
            with self.assertRaisesRegex(ConflictError, "MUST keys"):
                self.control.submit_workflow_scope_review(
                    reviewer["id"],
                    review=wrong_keys,
                    idempotency_key="wrong-scope-keys",
                )
            accepted.update(
                self.control.submit_workflow_scope_review(
                    reviewer["id"],
                    review=regression,
                    idempotency_key="round-zero-scope-review",
                )
            )
            repeated = self.control.submit_workflow_scope_review(
                reviewer["id"],
                review=regression,
                idempotency_key="round-zero-scope-review",
            )
            self.assertEqual(repeated, accepted)
            with self.assertRaisesRegex(ConflictError, "another scope review"):
                self.control.submit_workflow_scope_review(
                    reviewer["id"],
                    review=self.scope_review(),
                    idempotency_key="round-zero-scope-review",
                )
            with self.assertRaisesRegex(ConflictError, "derived scope outcome"):
                self.control.append_work_log(
                    reviewer["id"],
                    WorkLogEntry.from_mapping(
                        {
                            "schema_version": 2,
                            "kind": "review",
                            "summary": "Attempt to override the derived result.",
                            "details": [],
                            "artifacts": [],
                            "related_interaction_ids": [],
                            "candidate_revision": policy["head_revision"],
                            "review_outcome": "approved",
                        }
                    ),
                    idempotency_key="mismatched-derived-verdict",
                )

        completed_attempt = self.finish_run(
            reviewer,
            source_revision=policy["head_revision"],
            before="candidate\n",
            after="candidate\n",
            review_outcome="changes_requested",
            while_running=submit_scope,
        )

        self.assertEqual(accepted["expected_review_outcome"], "changes_requested")
        self.assertEqual(accepted["regression_probe_keys"], ["compatibility-probe"])
        stored = self.database.get_workflow_scope_review(
            gate["policy_id"], reviewer["id"], completed_attempt["id"]
        )
        self.assertEqual(stored, accepted)
        for statement in (
            "UPDATE workflow_scope_reviews SET created_at = created_at WHERE id = ?",
            "DELETE FROM workflow_scope_reviews WHERE id = ?",
        ):
            with (
                self.subTest(statement=statement),
                self.database.connect() as connection,
                self.assertRaises(sqlite3.IntegrityError),
            ):
                connection.execute(statement, (accepted["id"],))
        projected = next(
            row
            for row in ControlRoom(self.database).snapshot()["workflows"]
            if row["id"] == execution["id"]
        )
        self.assertEqual(
            (
                projected["scope_discovery_execution_id"],
                projected["scope_discovery_ruling_id"],
                projected["latest_scope_review_id"],
                projected["latest_scope_review_outcome"],
                projected["latest_scope_review_run_id"],
                projected["latest_scope_review_attempt_id"],
            ),
            (
                execution["scope_binding"]["discovery_execution_id"],
                execution["scope_binding"]["discovery_ruling_id"],
                accepted["id"],
                "changes_requested",
                reviewer["id"],
                completed_attempt["id"],
            ),
        )
        projected_json = canonical_json(projected)
        self.assertNotIn(regression.must_results[0].summary, projected_json)
        self.assertNotIn(regression.probes[0].summary, projected_json)
        self.assertTrue(
            self.director().advance(
                review_stage["id"], expected_version=review_stage["version"]
            )
        )
        correction = self.database.get_workflow_execution(execution["id"])
        self.assertEqual(
            (correction["stage"], correction["correction_round"]), ("build", 1)
        )
        self.assertEqual(
            correction["events"][-1]["metadata"]["scope_review_id"],
            accepted["id"],
        )
        self.assertEqual(
            correction["events"][-1]["metadata"]["round_cause"]["finding_classes"],
            ["regression", "scope_must_failure"],
        )
        evidence = next(
            item
            for item in self.database.list_gate_evidence(gate["policy_id"])
            if item["gate_name"] == "independent-review"
        )
        self.assertEqual(evidence["outcome"], "failed")

    def test_scoped_review_follow_up_is_nonblocking(self) -> None:
        execution = self.start_scoped_execution()
        review_stage, gate, reviewer = self.drive_build_to_review(
            execution, before="base\n", after="candidate\n"
        )
        policy = self.database.get_gate_policy(gate["policy_id"])
        follow_up = self.scope_review(
            base_finding="present",
            head_finding="present",
        )
        accepted: dict[str, object] = {}

        self.finish_run(
            reviewer,
            source_revision=policy["head_revision"],
            before="candidate\n",
            after="candidate\n",
            review_outcome="approved",
            while_running=lambda _attempt: accepted.update(
                self.control.submit_workflow_scope_review(
                    reviewer["id"],
                    review=follow_up,
                    idempotency_key="nonblocking-follow-up",
                )
            ),
        )

        self.assertEqual(accepted["expected_review_outcome"], "approved")
        self.assertEqual(accepted["follow_up_probe_keys"], ["compatibility-probe"])
        self.assertTrue(
            self.director().advance(
                review_stage["id"], expected_version=review_stage["version"]
            )
        )
        maintainer = self.database.get_workflow_execution(execution["id"])
        self.assertEqual(maintainer["stage"], "maintainer")
        self.assertEqual(
            maintainer["events"][-1]["metadata"]["scope_review_id"],
            accepted["id"],
        )
        evidence = next(
            item
            for item in self.database.list_gate_evidence(gate["policy_id"])
            if item["gate_name"] == "independent-review"
        )
        self.assertEqual(evidence["outcome"], "passed")

    def test_scoped_typed_verdict_requires_scope_artifact_first(self) -> None:
        execution = self.start_scoped_execution()
        _review_stage, gate, reviewer = self.drive_build_to_review(
            execution, before="base\n", after="candidate\n"
        )
        policy = self.database.get_gate_policy(gate["policy_id"])

        with self.assertRaisesRegex(ConflictError, "requires a scope review"):
            self.finish_run(
                reviewer,
                source_revision=policy["head_revision"],
                before="candidate\n",
                after="candidate\n",
                review_outcome="approved",
            )

    def test_reviewer_measurement_is_credential_free_supplemental_evidence(
        self,
    ) -> None:
        current_reviewer = self.database.get_agent_profile("Reviewer")
        self.database.add_agent_profile_version(
            name="Reviewer",
            spec=AgentProfileSpec.create(
                image="reviewer@sha256:measurement",
                command=["reviewer", "run"],
                network_mode="gateway_only",
                workspace_mode="read_only",
                gateway_capabilities=[
                    "run.describe",
                    "work.append",
                    "workflow.scope-review.submit",
                    "workflow.reviewer-measurement.submit",
                ],
            ),
            krab_identity_id=current_reviewer["krab_identity_id"],
            created_by=self.user["id"],
        )
        execution = self.start_execution(
            configuration_name="reviewer-measurement",
            external_id="workflow-reviewer-measurement",
            spec={
                "schema_version": 1,
                "review_separation": "different_profile_and_identity",
                "maintainer_approval": False,
                "validations": [],
                "max_correction_rounds": 2,
                "landing_mode": "manual",
            },
        )
        review, gate, reviewer = self.drive_build_to_review(
            execution, before="base\n", after="measured\n"
        )
        policy_record = self.database.get_gate_policy(gate["policy_id"])
        policy = GatePolicyManifest.from_mapping(policy_record["manifest"])
        submitted: list[dict[str, object]] = []

        def measure(attempt: dict[str, object]) -> None:
            measurement = ReviewerMeasurement(
                schema_version=1,
                inputs=ExactGateInputs.from_policy(gate["policy_id"], policy),
                attempt_id=attempt["id"],
                name="focused-tests",
                command=("python", "-m", "pytest", "tests/test_exact.py"),
                architecture="arm64",
                code_origin="/workspace/src/magic_glass_box",
                code_origin_sha256="9" * 64,
                interpreter="CPython 3.13.7",
                tool_observations=(
                    ReviewerToolObservation(
                        name="pytest", status="present", version="pytest 9.0.1"
                    ),
                ),
                exit_code=0,
                duration_ms=321,
                collected_count=3,
                executed_count=3,
                output_sha256="a" * 64,
                output_bytes=1234,
                result_field_semantics=ReviewerResultFieldSemantics(
                    exit_code="process exit status from the exact argv",
                    collected_count="tests selected by the exact pytest command",
                    executed_count="selected tests that reached an outcome",
                    output_sha256=("SHA-256 of combined stdout and stderr bytes"),
                ),
                comparison_rules=("normalize generated timestamps",),
            )
            stored = self.control.submit_reviewer_measurement(
                reviewer["id"],
                measurement=measurement,
                idempotency_key="reviewer-measurement-0001",
            )
            submitted.append(stored)
            self.assertEqual(
                self.control.submit_reviewer_measurement(
                    reviewer["id"],
                    measurement=measurement,
                    idempotency_key="reviewer-measurement-0001",
                ),
                stored,
            )
            self.assertRegex(stored["id"], r"^rvm_[0-9a-f]{32}$")
            self.assertEqual(
                set(stored),
                {
                    "id",
                    "policy_id",
                    "reviewer_attempt_id",
                    "schema_version",
                    "content_sha256",
                    "reviewer_run_id",
                    "profile_version_id",
                    "image_id",
                    "measurement",
                    "idempotency_key",
                    "created_at",
                    "authority",
                },
            )
            self.assertEqual(stored["policy_id"], gate["policy_id"])
            self.assertEqual(stored["reviewer_run_id"], reviewer["id"])
            self.assertEqual(stored["reviewer_attempt_id"], attempt["id"])
            self.assertEqual(
                stored["profile_version_id"], attempt["profile_version_id"]
            )
            self.assertEqual(stored["image_id"], attempt["image_id"])
            self.assertEqual(stored["measurement"], measurement.to_dict())
            self.assertEqual(stored["idempotency_key"], "reviewer-measurement-0001")
            self.assertIsInstance(stored["created_at"], str)
            self.assertEqual(
                stored["authority"],
                {
                    "credentials_exposed": False,
                    "effect_authority": False,
                    "workspace_mode": "read_only",
                },
            )
            self.assertEqual(self.database.list_gate_evidence(gate["policy_id"]), [])
            readiness = self.database.gate_readiness(gate["policy_id"])
            self.assertFalse(readiness["ready"])
            self.assertEqual(readiness["pending_count"], 1)

        self.finish_run(
            reviewer,
            source_revision=policy.head_revision,
            before="measured\n",
            after="measured\n",
            review_outcome="approved",
            while_running=measure,
        )
        self.assertEqual(len(submitted), 1)
        measurements = self.control.list_reviewer_measurements(
            gate["policy_id"], reviewer_run_id=reviewer["id"]
        )
        self.assertEqual(measurements, submitted)
        self.assertEqual(measurements[0]["image_id"], "sha256:" + "2" * 64)
        for valid_limit in (1, 500):
            with self.subTest(limit=valid_limit):
                self.assertEqual(
                    self.control.list_reviewer_measurements(
                        gate["policy_id"], limit=valid_limit
                    ),
                    submitted,
                )
        for invalid_limit in (True, "1", 0, 501):
            with self.subTest(limit=invalid_limit), self.assertRaises(ValueError):
                self.control.list_reviewer_measurements(
                    gate["policy_id"], limit=invalid_limit
                )
        with self.assertRaises(ValidationError):
            self.control.list_reviewer_measurements(
                gate["policy_id"], reviewer_run_id="r" * 65
            )
        with self.assertRaises(ValidationError):
            self.control.list_reviewer_measurements("g" * 65)
        with self.assertRaises(ValidationError):
            self.control.submit_reviewer_measurement(
                "r" * 65,
                measurement=ReviewerMeasurement.from_mapping(
                    submitted[0]["measurement"]
                ),
                idempotency_key="reviewer-measurement-overlong-run",
            )

        with self.assertRaisesRegex(ConflictError, "active reviewer attempt"):
            self.control.submit_reviewer_measurement(
                reviewer["id"],
                measurement=ReviewerMeasurement.from_mapping(
                    submitted[0]["measurement"]
                ),
                idempotency_key="reviewer-measurement-after-finish",
            )
        self.assertEqual(
            self.database.get_workflow_execution(review["id"])["stage"], "review"
        )

        self.database.add_agent_profile_version(
            name="Reviewer",
            spec=AgentProfileSpec.create(
                image="reviewer@sha256:credentialed-measurement",
                command=["reviewer", "run"],
                network_mode="gateway_only",
                workspace_mode="read_only",
                credential_names=["krab"],
                gateway_capabilities=[
                    "run.describe",
                    "work.append",
                    "interaction.read",
                    "workflow.scope-review.submit",
                    "workflow.reviewer-measurement.submit",
                ],
            ),
            krab_identity_id=current_reviewer["krab_identity_id"],
            created_by=self.user["id"],
        )
        credentialed_execution = self.start_execution(
            configuration_name="credentialed-reviewer-measurement",
            external_id="workflow-credentialed-reviewer-measurement",
            spec={
                "schema_version": 1,
                "review_separation": "different_profile_and_identity",
                "maintainer_approval": False,
                "validations": [],
                "max_correction_rounds": 2,
                "landing_mode": "manual",
            },
        )
        _credentialed_review, credentialed_gate, credentialed_reviewer = (
            self.drive_build_to_review(
                credentialed_execution,
                before="base\n",
                after="credentialed\n",
            )
        )
        credentialed_policy_record = self.database.get_gate_policy(
            credentialed_gate["policy_id"]
        )
        credentialed_policy = GatePolicyManifest.from_mapping(
            credentialed_policy_record["manifest"]
        )

        def reject_credentialed_measurement(attempt: dict[str, object]) -> None:
            credentialed_measurement = ReviewerMeasurement(
                schema_version=1,
                inputs=ExactGateInputs.from_policy(
                    credentialed_gate["policy_id"], credentialed_policy
                ),
                attempt_id=attempt["id"],
                name="focused-tests",
                command=("python", "-m", "pytest"),
                architecture="arm64",
                code_origin="/workspace/src",
                code_origin_sha256="9" * 64,
                interpreter="CPython 3.13.7",
                tool_observations=(
                    ReviewerToolObservation(
                        name="pytest", status="present", version="pytest 9.0.1"
                    ),
                ),
                exit_code=0,
                duration_ms=1,
                collected_count=1,
                executed_count=1,
                output_sha256="a" * 64,
                output_bytes=1,
                result_field_semantics=ReviewerResultFieldSemantics(
                    exit_code="process exit status from the exact argv",
                    collected_count="tests selected by the exact pytest command",
                    executed_count="selected tests that reached an outcome",
                    output_sha256=("SHA-256 of combined stdout and stderr bytes"),
                ),
                comparison_rules=(),
            )
            with self.assertRaisesRegex(ConflictError, "credential-free reviewer"):
                self.control.submit_reviewer_measurement(
                    credentialed_reviewer["id"],
                    measurement=credentialed_measurement,
                    idempotency_key="credentialed-measurement-rejected",
                )

        self.finish_run(
            credentialed_reviewer,
            source_revision=credentialed_policy.head_revision,
            before="credentialed\n",
            after="credentialed\n",
            review_outcome="approved",
            while_running=reject_credentialed_measurement,
        )
        self.assertEqual(
            self.control.list_reviewer_measurements(
                credentialed_gate["policy_id"],
                reviewer_run_id=credentialed_reviewer["id"],
            ),
            [],
        )

    def issue_provider_workflow_landing(
        self, *, configuration_name: str, external_id: str
    ) -> tuple[dict[str, object], dict[str, object], dict[str, object]]:
        execution = self.start_execution(
            configuration_name=configuration_name,
            external_id=external_id,
            spec={
                "schema_version": 1,
                "review_separation": "different_profile_and_identity",
                "maintainer_approval": False,
                "validations": [],
                "max_correction_rounds": 2,
                "landing_mode": "provider",
            },
        )
        landing, gate = self.drive_approved_to_landing(execution)
        self.assertTrue(
            self.director().advance(landing["id"], expected_version=landing["version"])
        )
        enqueued = self.database.get_workflow_execution(execution["id"])
        self.register_provider_landing_sidecar()
        target = self.control.configure_workflow_provider_landing(
            enqueued["id"],
            expected_version=enqueued["version"],
            resource_id="42",
            merge_method="squash",
            configured_by_handle="operator",
        )
        self.assertEqual(
            target,
            {
                "execution_id": enqueued["id"],
                "queue_item_id": enqueued["landing"]["queue_item_id"],
                "resource_id": "42",
                "merge_method": "squash",
                "created_by": "operator",
                "created_at": target["created_at"],
            },
        )
        repeated = self.control.configure_workflow_provider_landing(
            enqueued["id"],
            expected_version=enqueued["version"],
            resource_id="42",
            merge_method="squash",
            configured_by_handle="operator",
        )
        self.assertEqual(repeated, target)
        with self.assertRaises(ConcurrentUpdateError):
            self.control.configure_workflow_provider_landing(
                enqueued["id"],
                expected_version=enqueued["version"] + 1,
                resource_id="42",
                merge_method="squash",
                configured_by_handle="operator",
            )
        with self.assertRaisesRegex(ConflictError, "another provider target"):
            self.control.configure_workflow_provider_landing(
                enqueued["id"],
                expected_version=enqueued["version"],
                resource_id="43",
                merge_method="squash",
                configured_by_handle="operator",
            )
        self.assertFalse(
            self.director().advance(
                enqueued["id"], expected_version=enqueued["version"]
            )
        )
        claimed = self.database.get_workflow_execution(enqueued["id"])
        self.assertEqual(claimed["landing"]["queue_state"], "claimed")
        self.assertFalse(
            self.director().advance(claimed["id"], expected_version=claimed["version"])
        )
        issued_execution = self.database.get_workflow_execution(claimed["id"])
        self.assertEqual(issued_execution["landing"]["queue_state"], "awaiting_receipt")
        self.assertEqual(
            issued_execution["landing"]["provider_target"],
            {
                "resource_id": target["resource_id"],
                "merge_method": target["merge_method"],
                "created_by": target["created_by"],
                "created_at": target["created_at"],
            },
        )
        issued = self.control.get_provider_landing(
            issued_execution["landing"]["provider_landing_id"]
        )
        return issued_execution, gate, issued

    def start_activated_provider_execution(
        self, *, external_id: str, requested_by: str | None = None
    ) -> tuple[dict[str, object], dict[str, object], dict[str, dict[str, object]]]:
        sidecar_document = github_sidecar_spec(
            self.root / "activated-github.sock"
        ).to_dict()
        sidecar_document["capabilities"].append(
            {"name": "refs.publish", "version": 1, "mode": "effect"}
        )
        sidecar = ServiceSidecarSpec.from_mapping(sidecar_document)
        self.database.register_service_sidecar(
            name="activated-github", spec=sidecar, created_by=self.user["id"]
        )
        bindings = {
            name: self.database.bind_project_capability(
                project_key="workflow-project",
                capability_name=name,
                capability_version=1,
                sidecar_name="activated-github",
                mapping_name="primary",
                bound_by=self.user["id"],
            )
            for name in ("change.open", "landing.invoke", "refs.publish")
        }
        configuration = self.database.create_workflow_configuration(
            project_key="workflow-project",
            name=f"activated-{external_id}",
            spec=WorkflowConfigurationSpec.from_mapping(
                {
                    "schema_version": 1,
                    "review_separation": "different_profile_and_identity",
                    "maintainer_approval": True,
                    "validations": [
                        {
                            "name": "unit",
                            "image_id": "sha256:" + "9" * 64,
                            "command": ["true"],
                        }
                    ],
                    "max_correction_rounds": 2,
                    "landing_mode": "provider",
                }
            ),
            producer_profile_name="Producer",
            reviewer_profile_name="Reviewer",
            created_by=self.user["id"],
        )
        policy = self.database.create_workflow_policy(
            name=f"policy-{external_id}",
            spec=WorkflowPolicySpec.from_mapping(
                {
                    "schema_version": 1,
                    "prescription": {
                        "key": "implementation-v1",
                        "revision": IMPLEMENTATION_TEMPLATE_REVISION,
                    },
                    "evidence_floor": [
                        "maintainer_disposition",
                        "reviewed_content",
                        "validated_execution",
                    ],
                    "validation_obligations": ["tests"],
                    "resource_maxima": {
                        "review_rounds": 2,
                        "seat_count": 2,
                        "shared_host_concurrency": 1,
                        "wall_time_seconds": 10800,
                    },
                    "wake_mode": "manual",
                    "required_capabilities": [
                        {"mode": "effect", "name": name, "version": 1}
                        for name in ("change.open", "landing.invoke", "refs.publish")
                    ],
                    "landing_methods": ["squash"],
                    "allow_deferred_validation": True,
                }
            ),
            created_by=self.user["id"],
        )
        activation = self.database.create_workflow_activation(
            project_key="workflow-project",
            policy_name=policy["name"],
            expected_policy_version=1,
            spec=WorkflowActivationSpec.from_mapping(
                {
                    "schema_version": 1,
                    "policy_sha256": policy["content_sha256"],
                    "workflow_configuration_version_id": configuration[
                        "workflow_configuration_version_id"
                    ],
                    "validation_bindings": [
                        {"obligation": "tests", "validation": "unit"}
                    ],
                    "capability_bindings": [
                        {
                            "binding_id": bindings[name]["id"],
                            "mode": "effect",
                            "name": name,
                            "version": 1,
                        }
                        for name in ("change.open", "landing.invoke", "refs.publish")
                    ],
                    "resources": {
                        "review_rounds": 2,
                        "seat_count": 2,
                        "shared_host_concurrency": 1,
                        "wall_time_seconds": 10800,
                    },
                    "wake_bindings": [
                        {"role": "producer", "wake_class": "human_turn_only"},
                        {"role": "reviewer", "wake_class": "human_turn_only"},
                    ],
                    "merge_method": "squash",
                    "retired_rules": [],
                }
            ),
            acknowledged_by=self.user["id"],
        )
        item = self.database.import_work_item(
            project_key="workflow-project",
            envelope=WorkItemEnvelope.from_mapping(
                {
                    "schema_version": 1,
                    "source": "manual",
                    "external_id": external_id,
                    "source_updated_at": "2026-11-02T15:00:00Z",
                    "title": "Prove activated provider authority",
                    "brief": "Use only the exact activated provider bindings.",
                }
            ),
            imported_by=self.user["id"],
        )

        class Executor:
            @staticmethod
            def execute(_request: object) -> SandboxResult:
                return SandboxResult(
                    container_id="a" * 64,
                    container_name="activated-validation",
                    image_id="sha256:" + "9" * 64,
                    exit_code=0,
                )

        self.validation_executor = Executor()
        execution = self.database.start_workflow_execution(
            project_key="workflow-project",
            configuration_name=configuration["name"],
            work_item_id=item["id"],
            source_revision=self.base,
            expected_configuration_version=1,
            expected_context_version_id=self.project["context_version_id"],
            expected_work_item_version_id=item["work_item_version_id"],
            expected_thread_generation=1,
            expected_thread_version=1,
            expected_activation_version=1,
            idempotency_key=f"activated-{external_id}",
            requested_by=self.user["id"] if requested_by is None else requested_by,
        )
        return execution, activation, bindings

    def start_imitation_krab_activated_execution(
        self,
        *,
        policy_name: str,
        policy_sha256: str,
        external_id: str,
    ) -> tuple[
        dict[str, object],
        dict[str, object],
        dict[str, dict[str, object]],
    ]:
        repository = self.root / "imitation-krab"
        repository.mkdir()
        git(self.git_binary, "init", "--quiet", cwd=repository)
        (repository / "feature.txt").write_text("base\n", encoding="utf-8")
        (repository / "krab.py").write_text(
            "def coordinate() -> str:\n    return 'krab'\n", encoding="utf-8"
        )
        git(self.git_binary, "add", ".", cwd=repository)
        git(
            self.git_binary,
            "-c",
            "user.name=Test",
            "-c",
            "user.email=test@example.invalid",
            "commit",
            "--quiet",
            "-m",
            "imitation krab base",
            cwd=repository,
        )
        base = git(self.git_binary, "rev-parse", "HEAD", cwd=repository)
        project = self.database.create_project(
            instance_id=self.instance["id"],
            krab_project_id="prj_" + "4" * 32,
            krab_project_key="imitation-krab",
            display_name="Imitation Krab",
            context=ProjectContext.from_mapping(
                {
                    "purpose": "Keep coordination small, bounded, and loopback-first",
                    "repository_path": str(repository),
                    "default_branch": "main",
                }
            ),
            created_by=self.user["id"],
        )
        producer_identity = self.database.store_krab_identity(
            self.instance["id"],
            KrabIdentity("usr_" + "a" * 32, "ik-producer", 1),
            "file:/private/ik-producer",
        )
        reviewer_identity = self.database.store_krab_identity(
            self.instance["id"],
            KrabIdentity("usr_" + "b" * 32, "ik-reviewer", 1),
            "file:/private/ik-reviewer",
        )
        self.database.create_agent_profile(
            name="IK Producer",
            spec=AgentProfileSpec.create(
                image="ik-producer@sha256:abc",
                command=["ik-producer", "run"],
                network_mode="gateway_only",
                workspace_mode="copy_on_write",
                gateway_capabilities=["run.describe"],
            ),
            krab_identity_id=producer_identity["id"],
            created_by=self.user["id"],
        )
        self.database.create_agent_profile(
            name="IK Reviewer",
            spec=AgentProfileSpec.create(
                image="ik-reviewer@sha256:def",
                command=["ik-reviewer", "run"],
                network_mode="gateway_only",
                workspace_mode="read_only",
                gateway_capabilities=["run.describe", "work.append"],
            ),
            krab_identity_id=reviewer_identity["id"],
            created_by=self.user["id"],
        )
        configuration = self.database.create_workflow_configuration(
            project_key="imitation-krab",
            name="implementation",
            spec=WorkflowConfigurationSpec.from_mapping(
                {
                    "schema_version": 1,
                    "review_separation": "different_profile_and_identity",
                    "maintainer_approval": True,
                    "validations": [
                        {
                            "name": "unit",
                            "image_id": "sha256:" + "9" * 64,
                            "command": ["python", "-m", "unittest"],
                        }
                    ],
                    "max_correction_rounds": 1,
                    "landing_mode": "provider",
                }
            ),
            producer_profile_name="IK Producer",
            reviewer_profile_name="IK Reviewer",
            created_by=self.user["id"],
        )
        sidecar_document = github_sidecar_spec(
            self.root / "imitation-krab-github.sock"
        ).to_dict()
        sidecar_document["deployment_sha256"] = "4" * 64
        sidecar_document["mappings"][0]["repository"] = "psyberone/imitation-krab"
        sidecar_document["mappings"][0]["account"] = "ik-bot"
        sidecar_document["capabilities"].append(
            {"name": "refs.publish", "version": 1, "mode": "effect"}
        )
        sidecar = ServiceSidecarSpec.from_mapping(sidecar_document)
        self.database.register_service_sidecar(
            name="imitation-krab-github",
            spec=sidecar,
            created_by=self.user["id"],
        )
        bindings = {
            name: self.database.bind_project_capability(
                project_key="imitation-krab",
                capability_name=name,
                capability_version=1,
                sidecar_name="imitation-krab-github",
                mapping_name="primary",
                bound_by=self.user["id"],
            )
            for name in ("change.open", "landing.invoke", "refs.publish")
        }
        activation = self.database.create_workflow_activation(
            project_key="imitation-krab",
            policy_name=policy_name,
            expected_policy_version=1,
            spec=WorkflowActivationSpec.from_mapping(
                {
                    "schema_version": 1,
                    "policy_sha256": policy_sha256,
                    "workflow_configuration_version_id": configuration[
                        "workflow_configuration_version_id"
                    ],
                    "validation_bindings": [
                        {"obligation": "tests", "validation": "unit"}
                    ],
                    "capability_bindings": [
                        {
                            "binding_id": bindings[name]["id"],
                            "mode": "effect",
                            "name": name,
                            "version": 1,
                        }
                        for name in (
                            "change.open",
                            "landing.invoke",
                            "refs.publish",
                        )
                    ],
                    "resources": {
                        "review_rounds": 1,
                        "seat_count": 2,
                        "shared_host_concurrency": 1,
                        "wall_time_seconds": 7200,
                    },
                    "wake_bindings": [
                        {"role": "producer", "wake_class": "human_turn_only"},
                        {"role": "reviewer", "wake_class": "human_turn_only"},
                    ],
                    "merge_method": "squash",
                    "retired_rules": [],
                }
            ),
            acknowledged_by=self.user["id"],
        )
        item = self.database.import_work_item(
            project_key="imitation-krab",
            envelope=WorkItemEnvelope.from_mapping(
                {
                    "schema_version": 1,
                    "source": "jira",
                    "external_id": external_id,
                    "source_updated_at": "2026-11-02T16:00:00Z",
                    "title": "Keep the health probe contract exact",
                    "brief": "Exercise the same policy with Krab-local bindings.",
                }
            ),
            imported_by=self.user["id"],
        )
        execution = self.database.start_workflow_execution(
            project_key="imitation-krab",
            configuration_name=configuration["name"],
            work_item_id=item["id"],
            source_revision=base,
            expected_configuration_version=1,
            expected_context_version_id=project["context_version_id"],
            expected_work_item_version_id=item["work_item_version_id"],
            expected_thread_generation=1,
            expected_thread_version=1,
            expected_activation_version=1,
            idempotency_key=f"activated-{external_id}",
            requested_by=self.user["id"],
        )
        return execution, activation, bindings

    def activated_provider_landing(
        self,
        *,
        external_id: str,
        body: str = "Exact activated workflow proposal.",
    ) -> tuple[
        dict[str, object],
        dict[str, object],
        dict[str, object],
        dict[str, dict[str, object]],
    ]:
        execution, activation, bindings = self.start_activated_provider_execution(
            external_id=external_id
        )
        landing, gate = self.drive_approved_to_landing(execution)
        self.assertTrue(
            self.director().advance(landing["id"], expected_version=landing["version"])
        )
        enqueued = self.database.get_workflow_execution(execution["id"])
        self.control.configure_workflow_provider_intent(
            enqueued["id"],
            expected_version=enqueued["version"],
            head_ref=f"refs/heads/mgb/{external_id}",
            title="Prove activated provider authority",
            body=body,
            draft=False,
            configured_by_handle="operator",
        )
        self.drive_activated_provider_effects(enqueued, bindings=bindings)
        return enqueued, gate, activation, bindings

    def issue_activated_provider_landing(
        self, *, external_id: str
    ) -> tuple[dict[str, object], dict[str, object], dict[str, object]]:
        enqueued, gate, _activation, _bindings = self.activated_provider_landing(
            external_id=external_id
        )
        self.assertFalse(
            self.director().advance(
                enqueued["id"], expected_version=enqueued["version"]
            )
        )
        claimed = self.database.get_workflow_execution(enqueued["id"])
        self.assertFalse(
            self.director().advance(claimed["id"], expected_version=claimed["version"])
        )
        awaiting = self.database.get_workflow_execution(enqueued["id"])
        issued = self.control.get_provider_landing(
            awaiting["landing"]["provider_landing_id"]
        )
        return awaiting, gate, issued

    @staticmethod
    def activated_effect_response(
        request: ServiceOperationRequest,
        *,
        change_id: str = "42",
        include_result: bool = True,
        closure_references: tuple[str, ...] = (),
    ) -> ServiceOperationResponse:
        observed_revision = request.target.desired_revision
        assert observed_revision is not None
        if request.capability.name == "refs.publish":
            result = {
                "schema_version": 1,
                "candidate_id": request.target.resource_id,
                "target_ref": request.parameters["target_ref"],
                "published_revision": observed_revision,
                "secondary_effects": [],
            }
            published_ref = str(request.parameters["target_ref"])
            identity = (
                f"github:{request.mapping.host}/{request.mapping.repository}/ref/"
                + published_ref.removeprefix("refs/heads/").replace("/", "-")
            )
        else:
            observed_effects = tuple(
                f"issue.close:{reference}" for reference in closure_references
            )
            result = {
                "schema_version": (
                    2 if "expected_secondary_effects" in request.parameters else 1
                ),
                "change_id": change_id,
                "base_ref": request.parameters["base_ref"],
                "head_ref": request.parameters["head_ref"],
                "base_revision": request.target.expected_revision,
                "head_revision": observed_revision,
                "title": request.parameters["title"],
                "body": request.parameters["body"],
                "draft": request.parameters["draft"],
                "state": "open",
                **(
                    {"closure_references": list(closure_references)}
                    if "expected_secondary_effects" in request.parameters
                    else {}
                ),
                "secondary_effects": list(observed_effects),
            }
            identity = (
                f"github:{request.mapping.host}/{request.mapping.repository}/pull/"
                f"{change_id}"
            )
        return ServiceOperationResponse.from_mapping(
            {
                **request.correlation_dict(),
                "outcome": "succeeded",
                "provider_status": 200,
                "request_bytes": 64,
                "response_bytes": 256,
                "error_code": None,
                "retry_after_seconds": None,
                "receipt": {
                    "remote_identity": identity,
                    "observed_revision": observed_revision,
                    "evidence_sha256": "3" * 64,
                    "closed_references": [],
                    **({"result": result} if include_result else {}),
                },
            }
        )

    def complete_activated_provider_effect(
        self,
        effect: dict[str, object],
        *,
        include_result: bool = True,
        change_id: str = "42",
        closure_references: tuple[str, ...] = (),
    ) -> None:
        operation = self.database.get_service_operation(
            str(effect["service_operation_id"])
        )
        dispatch = self.database.begin_service_operation_attempt(
            operation["id"],
            phase="invoke",
            owner_id="activated-provider-effect",
            expected_version=operation["version"],
            lease_seconds=60,
        )
        request = ServiceOperationRequest.from_mapping(dispatch["request"])
        response = self.activated_effect_response(
            request,
            change_id=change_id,
            include_result=include_result,
            closure_references=closure_references,
        )
        response.validate_correlation(request)
        self.database.complete_service_operation_attempt(
            dispatch["attempt"]["id"],
            owner_id="activated-provider-effect",
            expected_operation_version=dispatch["operation"]["version"],
            response=response,
        )

    def interrupt_and_reconcile_activated_effect(
        self,
        effect: dict[str, object],
        *,
        change_id: str,
        owner_suffix: str,
    ) -> dict[str, object]:
        operation = self.database.get_service_operation(
            str(effect["service_operation_id"])
        )
        lost_owner = f"lost-{owner_suffix}"
        dispatch = self.database.begin_service_operation_attempt(
            operation["id"],
            phase="invoke",
            owner_id=lost_owner,
            expected_version=operation["version"],
            lease_seconds=60,
        )
        self.database.fail_service_operation_attempt(
            dispatch["attempt"]["id"],
            owner_id=lost_owner,
            expected_operation_version=dispatch["operation"]["version"],
            outcome="ambiguous",
            error_code="receipt_lost",
        )
        uncertain = self.database.get_service_operation(operation["id"])
        self.assertEqual(uncertain["state"], "uncertain")
        self.assertIsNone(uncertain["attempts"][-1]["receipt"])

        replacement = Database(self.database.path)
        reconcile_owner = f"replacement-{owner_suffix}"
        reconciliation = replacement.begin_service_operation_attempt(
            operation["id"],
            phase="reconcile",
            owner_id=reconcile_owner,
            expected_version=uncertain["version"],
            lease_seconds=60,
        )
        request = ServiceOperationRequest.from_mapping(reconciliation["request"])
        response = self.activated_effect_response(request, change_id=change_id)
        response.validate_correlation(request)
        settled = replacement.complete_service_operation_attempt(
            reconciliation["attempt"]["id"],
            owner_id=reconcile_owner,
            expected_operation_version=reconciliation["operation"]["version"],
            response=response,
        )
        self.assertEqual(settled["state"], "succeeded")
        self.assertEqual(
            [(attempt["phase"], attempt["outcome"]) for attempt in settled["attempts"]],
            [("invoke", "ambiguous"), ("reconcile", "succeeded")],
        )
        return settled

    def drive_activated_provider_effects(
        self,
        execution: dict[str, object],
        *,
        bindings: dict[str, dict[str, object]],
        derive_target: bool = True,
    ) -> dict[str, object]:
        current = self.database.get_workflow_execution(str(execution["id"]))
        for capability_name in ("refs.publish", "change.open"):
            self.assertFalse(
                self.director().advance(
                    current["id"], expected_version=current["version"]
                )
            )
            current = self.database.get_workflow_execution(current["id"])
            effect = current["landing"]["provider_intent"]["effects"][capability_name]
            self.assertEqual(
                effect["capability_binding_id"], bindings[capability_name]["id"]
            )
            self.complete_activated_provider_effect(effect)
            self.assertFalse(
                self.director().advance(
                    current["id"], expected_version=current["version"]
                )
            )
            current = self.database.get_workflow_execution(current["id"])
            self.assertEqual(
                current["landing"]["provider_intent"]["effects"][capability_name][
                    "state"
                ],
                "confirmed",
            )
        if not derive_target:
            return current
        self.assertFalse(
            self.director().advance(current["id"], expected_version=current["version"])
        )
        current = self.database.get_workflow_execution(current["id"])
        self.assertEqual(current["landing"]["provider_target"]["resource_id"], "42")
        return current

    def drive_activated_provider_effects_with_interruption(
        self,
        execution: dict[str, object],
        *,
        bindings: dict[str, dict[str, object]],
        change_id: str,
        owner_suffix: str,
    ) -> dict[str, object]:
        current = self.database.get_workflow_execution(str(execution["id"]))
        for capability_name in ("refs.publish", "change.open"):
            self.assertFalse(
                self.director().advance(
                    current["id"], expected_version=current["version"]
                )
            )
            current = self.database.get_workflow_execution(current["id"])
            effect = current["landing"]["provider_intent"]["effects"][capability_name]
            self.assertEqual(
                effect["capability_binding_id"], bindings[capability_name]["id"]
            )
            if capability_name == "change.open":
                self.interrupt_and_reconcile_activated_effect(
                    effect,
                    change_id=change_id,
                    owner_suffix=owner_suffix,
                )
            else:
                self.complete_activated_provider_effect(effect, change_id=change_id)
            self.assertFalse(
                self.director().advance(
                    current["id"], expected_version=current["version"]
                )
            )
            current = self.database.get_workflow_execution(current["id"])
            self.assertEqual(
                current["landing"]["provider_intent"]["effects"][capability_name][
                    "state"
                ],
                "confirmed",
            )
        self.assertFalse(
            self.director().advance(current["id"], expected_version=current["version"])
        )
        current = self.database.get_workflow_execution(current["id"])
        self.assertEqual(
            current["landing"]["provider_target"]["resource_id"], change_id
        )
        return current

    def test_provider_effect_transport_ambiguity_defers_for_replacement_reconcile(
        self,
    ) -> None:
        execution, _activation, _bindings = self.start_activated_provider_execution(
            external_id="activated-effect-controller-restart"
        )
        landing, _gate = self.drive_approved_to_landing(execution)
        self.assertTrue(
            self.director().advance(landing["id"], expected_version=landing["version"])
        )
        enqueued = self.database.get_workflow_execution(execution["id"])
        self.control.configure_workflow_provider_intent(
            enqueued["id"],
            expected_version=enqueued["version"],
            head_ref="refs/heads/mgb/activated-effect-controller-restart",
            title="Prove activated provider authority",
            body="Lose one response after the provider accepted the effect.",
            draft=False,
            configured_by_handle="operator",
        )
        self.assertFalse(
            self.director().advance(
                enqueued["id"], expected_version=enqueued["version"]
            )
        )
        issued = self.database.get_workflow_execution(enqueued["id"])
        effect = issued["landing"]["provider_intent"]["effects"]["refs.publish"]

        class LostReceiptClient:
            @staticmethod
            def invoke(_request: ServiceOperationRequest) -> ServiceOperationResponse:
                raise ServiceSidecarAmbiguousError("receipt lost after dispatch")

        interrupted_control = ControlPlane(
            self.database, service_client_factory=lambda _path: LostReceiptClient()
        )
        interrupted = WorkflowDirector(
            interrupted_control,
            self.results,
            self.candidates,
            self.validation_executor,
        )

        class Coordinator:
            @staticmethod
            def execute(_run_id: str) -> dict[str, object]:
                return {}

            @staticmethod
            def reconcile(_run_id: str | None = None) -> list[dict[str, object]]:
                return []

        class Transport:
            @staticmethod
            def remind_interaction(*_args: object, **_kwargs: object) -> int:
                return 1

        supervisor = Supervisor(
            self.database,
            Coordinator(),
            Transport(),
            workflow_director=interrupted,
            poll_interval=0.05,
            action_lease_seconds=10,
            action_timeout=1,
        )
        self.addCleanup(supervisor.close)
        supervisor.tick(wait=True)
        uncertain = self.database.get_service_operation(effect["service_operation_id"])
        self.assertEqual(uncertain["state"], "uncertain")
        self.assertEqual(
            [
                (attempt["phase"], attempt["outcome"])
                for attempt in uncertain["attempts"]
            ],
            [("invoke", "ambiguous")],
        )
        actions = [
            action
            for action in self.database.list_supervisor_actions()
            if action["workflow_execution_id"] == issued["id"]
            and action["subject_version"] == issued["version"]
        ]
        self.assertEqual(len(actions), 1)
        self.assertEqual(actions[0]["state"], "pending")
        self.assertEqual(actions[0]["attempt_count"], 0)

        requests: list[ServiceOperationRequest] = []

        class ReconcileClient:
            @staticmethod
            def invoke(request: ServiceOperationRequest) -> ServiceOperationResponse:
                requests.append(request)
                return self.activated_effect_response(request)

        replacement_control = ControlPlane(
            Database(self.database.path),
            service_client_factory=lambda _path: ReconcileClient(),
        )
        replacement = WorkflowDirector(
            replacement_control,
            self.results,
            self.candidates,
            self.validation_executor,
        )
        current = replacement_control.database.get_workflow_execution(issued["id"])
        self.assertFalse(
            replacement.advance(current["id"], expected_version=current["version"])
        )
        self.assertEqual([request.phase for request in requests], ["reconcile"])
        settled = replacement_control.database.get_service_operation(
            effect["service_operation_id"]
        )
        self.assertEqual(settled["state"], "succeeded")
        self.assertEqual(
            [(attempt["phase"], attempt["outcome"]) for attempt in settled["attempts"]],
            [("invoke", "ambiguous"), ("reconcile", "succeeded")],
        )

    def complete_provider_operation(
        self,
        issued: dict[str, object],
        *,
        outcome: str,
        observed_revision: str | None = None,
    ) -> None:
        operation = issued["operation"]
        dispatch = self.database.begin_service_operation_attempt(
            operation["id"],
            phase="invoke",
            owner_id="replacement-provider",
            expected_version=operation["version"],
            lease_seconds=60,
        )
        request = ServiceOperationRequest.from_mapping(dispatch["request"])
        response = ServiceOperationResponse.from_mapping(
            {
                **request.correlation_dict(),
                "outcome": outcome,
                "provider_status": 200 if outcome == "succeeded" else 403,
                "request_bytes": 64,
                "response_bytes": 128,
                "error_code": None if outcome == "succeeded" else "github-denied",
                "retry_after_seconds": None,
                "receipt": (
                    {
                        "remote_identity": "github:github.com/acme/widgets/pull/42",
                        "observed_revision": observed_revision,
                        "evidence_sha256": "3" * 64,
                        "closed_references": ["github:github.com/acme/widgets/pull/42"],
                    }
                    if outcome == "succeeded"
                    else None
                ),
            }
        )
        self.database.complete_service_operation_attempt(
            dispatch["attempt"]["id"],
            owner_id="replacement-provider",
            expected_operation_version=dispatch["operation"]["version"],
            response=response,
        )

    def complete_activated_landing_operation(
        self,
        issued: dict[str, object],
        *,
        expected_tree: str,
        observed_tree: str,
        readback_overrides: dict[str, object] | None = None,
    ) -> None:
        operation = issued["operation"]
        dispatch = self.database.begin_service_operation_attempt(
            operation["id"],
            phase="invoke",
            owner_id="activated-provider",
            expected_version=operation["version"],
            lease_seconds=60,
        )
        request = ServiceOperationRequest.from_mapping(dispatch["request"])
        observed_revision = "f" * 40
        change_id = str(request.target.resource_id)
        identity = (
            f"github:{request.mapping.host}/{request.mapping.repository}/pull/"
            f"{change_id}"
        )
        with self.database.connect() as connection:
            intent_row = connection.execute(
                "SELECT intent.intent_json FROM workflow_provider_intents intent "
                "JOIN workflow_landing_bindings landing "
                "ON landing.execution_id = intent.workflow_execution_id "
                "WHERE landing.queue_item_id = ?",
                (issued["provider_landing"]["queue_item_id"],),
            ).fetchone()
        assert intent_row is not None
        intent = json.loads(intent_row["intent_json"])
        readback: dict[str, object] = {
            "schema_version": 2,
            "change_id": change_id,
            "base_ref": str(request.parameters["integration_ref"]),
            "head_ref": intent["head_ref"],
            "candidate_revision": request.target.desired_revision,
            "landing_revision": observed_revision,
            "landing_tree": observed_tree,
            "landing_parent_revisions": [request.target.expected_revision],
            "landing_commit_message": (
                intent["title"] + (f"\n\n{intent['body']}" if intent["body"] else "")
            ),
            "primary_ref": str(request.parameters["integration_ref"]),
            "primary_revision": observed_revision,
            "first_parent_status": "contains",
            "title": intent["title"],
            "body": intent["body"],
            "draft": intent["draft"],
            "state": "closed",
            "closure_references": [],
            "secondary_effects": [],
        }
        readback.update(readback_overrides or {})
        response = ServiceOperationResponse.from_mapping(
            {
                **request.correlation_dict(),
                "outcome": "succeeded",
                "provider_status": 200,
                "request_bytes": 64,
                "response_bytes": 256,
                "error_code": None,
                "retry_after_seconds": None,
                "receipt": {
                    "remote_identity": identity,
                    "observed_revision": observed_revision,
                    "evidence_sha256": "3" * 64,
                    "closed_references": [identity],
                    "result": readback,
                },
            }
        )
        response.validate_correlation(request)
        self.database.complete_service_operation_attempt(
            dispatch["attempt"]["id"],
            owner_id="activated-provider",
            expected_operation_version=dispatch["operation"]["version"],
            response=response,
        )
        self.assertEqual(
            expected_tree,
            issued["provider_landing"]["request"]["tree_revision"],
        )

    def complete_activated_to_closeout(
        self,
        *,
        external_id: str,
        readback_overrides: dict[str, object] | None = None,
    ) -> dict[str, object]:
        enqueued, gate, _activation, _bindings = self.activated_provider_landing(
            external_id=external_id
        )
        self.assertFalse(
            self.director().advance(
                enqueued["id"], expected_version=enqueued["version"]
            )
        )
        claimed = self.database.get_workflow_execution(enqueued["id"])
        self.assertFalse(
            self.director().advance(claimed["id"], expected_version=claimed["version"])
        )
        awaiting = self.database.get_workflow_execution(enqueued["id"])
        issued = self.control.get_provider_landing(
            awaiting["landing"]["provider_landing_id"]
        )
        expected_tree = self.database.get_gate_policy(gate["policy_id"])[
            "tree_revision"
        ]
        self.complete_activated_landing_operation(
            issued,
            expected_tree=expected_tree,
            observed_tree=expected_tree,
            readback_overrides=readback_overrides,
        )
        self.assertFalse(
            self.director().advance(
                awaiting["id"], expected_version=awaiting["version"]
            )
        )
        landed = self.database.get_workflow_execution(awaiting["id"])
        self.assertTrue(
            self.director().advance(landed["id"], expected_version=landed["version"])
        )
        completion = self.database.get_workflow_execution(landed["id"])
        self.assertEqual(completion["stage"], "completion")
        return completion

    def test_activated_provider_landing_never_falls_back_to_a_rebound_capability(
        self,
    ) -> None:
        enqueued, _gate, _activation, bindings = self.activated_provider_landing(
            external_id="activated-binding-pin"
        )
        pinned = bindings["landing.invoke"]
        self.database.unbind_project_capability(
            pinned["id"],
            expected_version=pinned["version"],
            unbound_by=self.user["id"],
        )
        replacement = self.database.bind_project_capability(
            project_key="workflow-project",
            capability_name="landing.invoke",
            capability_version=1,
            sidecar_name="activated-github",
            mapping_name="primary",
            bound_by=self.user["id"],
        )
        self.assertNotEqual(replacement["id"], pinned["id"])

        self.assertFalse(
            self.director().advance(
                enqueued["id"], expected_version=enqueued["version"]
            )
        )

        unchanged = self.database.get_workflow_execution(enqueued["id"])
        self.assertEqual(unchanged["landing"]["queue_state"], "queued")
        self.assertFalse(unchanged["landing"]["provider_available"])
        self.assertIsNone(unchanged["landing"]["provider_landing_id"])

    def test_activated_provider_intent_rejects_wrong_project_metadata(self) -> None:
        execution, _activation, _bindings = self.start_activated_provider_execution(
            external_id="activated-wrong-project-metadata"
        )
        landing, _gate = self.drive_approved_to_landing(execution)
        self.assertTrue(
            self.director().advance(landing["id"], expected_version=landing["version"])
        )
        enqueued = self.database.get_workflow_execution(execution["id"])

        with self.assertRaisesRegex(ConflictError, "pinned work item"):
            self.control.configure_workflow_provider_intent(
                enqueued["id"],
                expected_version=enqueued["version"],
                head_ref="refs/heads/mgb/wrong-project",
                title="Imitation Krab candidate",
                body="Metadata copied from another project.",
                draft=False,
                configured_by_handle="operator",
            )

        unchanged = self.database.get_workflow_execution(enqueued["id"])
        self.assertIsNone(unchanged["landing"]["provider_intent"])
        self.assertIsNone(unchanged["landing"]["provider_target"])

    def test_activated_provider_effects_are_pinned_and_derive_target(self) -> None:
        execution, _activation, bindings = self.start_activated_provider_execution(
            external_id="activated-effect-chain"
        )
        landing, _gate = self.drive_approved_to_landing(execution)
        self.assertTrue(
            self.director().advance(landing["id"], expected_version=landing["version"])
        )
        enqueued = self.database.get_workflow_execution(execution["id"])
        intent = self.control.configure_workflow_provider_intent(
            enqueued["id"],
            expected_version=enqueued["version"],
            head_ref="refs/heads/mgb/activated-effect-chain",
            title="Prove activated provider authority",
            body="Exact activated workflow proposal.",
            draft=False,
            configured_by_handle="operator",
        )

        self.assertEqual(intent["intent"]["project_id"], self.project["id"])
        self.assertEqual(intent["candidate_id"], enqueued["landing"]["candidate_id"])
        completed = self.drive_activated_provider_effects(enqueued, bindings=bindings)

        target = completed["landing"]["provider_target"]
        self.assertEqual(target["resource_id"], "42")
        self.assertEqual(target["intent_id"], intent["id"])
        self.assertIsNotNone(target["change_effect_id"])
        self.assertEqual(completed["responsibility"]["reason"], "landing_dispatch")

    def test_activated_landing_refetches_after_provider_request_return_shape(
        self,
    ) -> None:
        enqueued, _gate, _activation, _bindings = self.activated_provider_landing(
            external_id="activated-provider-return-shape"
        )
        self.assertFalse(
            self.director().advance(
                enqueued["id"], expected_version=enqueued["version"]
            )
        )
        claimed = self.database.get_workflow_execution(enqueued["id"])
        original = self.control.issue_provider_landing

        def issue_with_provider_only_shape(*args: object, **kwargs: object) -> object:
            original(*args, **kwargs)
            return {
                "provider_landing_id": "plr_return_shape_only",
                "operation_id": "sop_return_shape_only",
            }

        with mock.patch.object(
            self.control,
            "issue_provider_landing",
            side_effect=issue_with_provider_only_shape,
        ):
            self.assertFalse(
                self.director().advance(
                    claimed["id"], expected_version=claimed["version"]
                )
            )

        refetched = self.database.get_workflow_execution(claimed["id"])
        self.assertEqual(refetched["landing"]["queue_state"], "awaiting_receipt")
        self.assertIsNotNone(refetched["landing"]["provider_landing_id"])

    def test_confirmed_readback_derives_an_exact_normalized_target(self) -> None:
        execution, _activation, bindings = self.start_activated_provider_execution(
            external_id="activated-exact-derived-target"
        )
        landing, _gate = self.drive_approved_to_landing(execution)
        self.assertTrue(
            self.director().advance(landing["id"], expected_version=landing["version"])
        )
        enqueued = self.database.get_workflow_execution(execution["id"])
        intent = self.control.configure_workflow_provider_intent(
            enqueued["id"],
            expected_version=enqueued["version"],
            head_ref="refs/heads/mgb/activated-exact-derived-target",
            title="Prove activated provider authority",
            body="Exact activated workflow proposal.",
            draft=False,
            configured_by_handle="operator",
        )
        settled = self.drive_activated_provider_effects(
            enqueued, bindings=bindings, derive_target=False
        )
        change_effect = settled["landing"]["provider_intent"]["effects"]["change.open"]

        derived = self.control.derive_workflow_provider_target(
            settled["id"], expected_version=settled["version"]
        )

        self.assertEqual(
            set(derived),
            {
                "execution_id",
                "queue_item_id",
                "resource_id",
                "merge_method",
                "created_by",
                "created_at",
                "intent_id",
                "change_effect_id",
            },
        )
        self.assertEqual(derived["execution_id"], settled["id"])
        self.assertEqual(derived["queue_item_id"], settled["landing"]["queue_item_id"])
        self.assertEqual(derived["resource_id"], "42")
        self.assertEqual(derived["merge_method"], "squash")
        self.assertEqual(derived["created_by"], "operator")
        self.assertTrue(derived["created_at"])
        self.assertEqual(derived["intent_id"], intent["id"])
        self.assertEqual(derived["change_effect_id"], change_effect["id"])

    def test_target_derivation_requires_a_source_and_active_landing_stage(self) -> None:
        execution, _activation, bindings = self.start_activated_provider_execution(
            external_id="activated-derived-target-state"
        )
        landing, _gate = self.drive_approved_to_landing(execution)
        self.assertTrue(
            self.director().advance(landing["id"], expected_version=landing["version"])
        )
        enqueued = self.database.get_workflow_execution(execution["id"])
        with self.assertRaisesRegex(ConflictError, "change-open effect"):
            self.control.derive_workflow_provider_target(
                enqueued["id"], expected_version=enqueued["version"]
            )
        self.control.configure_workflow_provider_intent(
            enqueued["id"],
            expected_version=enqueued["version"],
            head_ref="refs/heads/mgb/activated-derived-target-state",
            title="Prove activated provider authority",
            body="Exact activated workflow proposal.",
            draft=False,
            configured_by_handle="operator",
        )
        settled = self.drive_activated_provider_effects(
            enqueued, bindings=bindings, derive_target=False
        )
        cancelled = self.control.cancel_workflow_execution(
            settled["id"],
            expected_version=settled["version"],
            cancelled_by_handle="operator",
            reason="Prove that inactive workflows cannot derive provider targets.",
        )

        with self.assertRaisesRegex(ConflictError, "awaiting landing"):
            self.control.derive_workflow_provider_target(
                cancelled["id"], expected_version=cancelled["version"]
            )

    def test_confirmed_readback_adopts_only_a_matching_v47_provider_target(
        self,
    ) -> None:
        execution, _activation, bindings = self.start_activated_provider_execution(
            external_id="activated-v47-target"
        )
        landing, _gate = self.drive_approved_to_landing(execution)
        self.assertTrue(
            self.director().advance(landing["id"], expected_version=landing["version"])
        )
        enqueued = self.database.get_workflow_execution(execution["id"])
        with self.database.connect() as connection, connection:
            connection.execute(
                "INSERT INTO workflow_provider_targets "
                "(execution_id, queue_item_id, resource_id, merge_method, "
                "created_by, created_at) VALUES (?, ?, '42', 'squash', ?, ?)",
                (
                    enqueued["id"],
                    enqueued["landing"]["queue_item_id"],
                    self.user["id"],
                    self.database.now(),
                ),
            )
        intent = self.control.configure_workflow_provider_intent(
            enqueued["id"],
            expected_version=enqueued["version"],
            head_ref="refs/heads/mgb/activated-v47-target",
            title="Prove activated provider authority",
            body="Exact activated workflow proposal.",
            draft=False,
            configured_by_handle="operator",
        )

        settled = self.drive_activated_provider_effects(
            enqueued, bindings=bindings, derive_target=False
        )
        adopted = self.control.derive_workflow_provider_target(
            settled["id"], expected_version=settled["version"]
        )
        self.assertEqual(
            set(adopted),
            {
                "execution_id",
                "queue_item_id",
                "resource_id",
                "merge_method",
                "created_by",
                "created_at",
                "intent_id",
                "change_effect_id",
            },
        )
        self.assertEqual(adopted["intent_id"], intent["id"])
        self.assertEqual(
            adopted["change_effect_id"],
            settled["landing"]["provider_intent"]["effects"]["change.open"]["id"],
        )
        completed = self.database.get_workflow_execution(settled["id"])
        target = completed["landing"]["provider_target"]
        self.assertEqual(target["resource_id"], "42")
        self.assertEqual(target["intent_id"], intent["id"])
        self.assertIsNotNone(target["change_effect_id"])

    def test_confirmed_readback_rejects_a_mismatched_v47_provider_target(
        self,
    ) -> None:
        execution, _activation, bindings = self.start_activated_provider_execution(
            external_id="activated-v47-target-mismatch"
        )
        landing, _gate = self.drive_approved_to_landing(execution)
        self.assertTrue(
            self.director().advance(landing["id"], expected_version=landing["version"])
        )
        enqueued = self.database.get_workflow_execution(execution["id"])
        with self.database.connect() as connection, connection:
            connection.execute(
                "INSERT INTO workflow_provider_targets "
                "(execution_id, queue_item_id, resource_id, merge_method, "
                "created_by, created_at) VALUES (?, ?, '999', 'squash', ?, ?)",
                (
                    enqueued["id"],
                    enqueued["landing"]["queue_item_id"],
                    self.user["id"],
                    self.database.now(),
                ),
            )
        self.control.configure_workflow_provider_intent(
            enqueued["id"],
            expected_version=enqueued["version"],
            head_ref="refs/heads/mgb/activated-v47-target-mismatch",
            title="Prove activated provider authority",
            body="Exact activated workflow proposal.",
            draft=False,
            configured_by_handle="operator",
        )

        with self.assertRaisesRegex(ConflictError, "differs from its readback"):
            self.drive_activated_provider_effects(enqueued, bindings=bindings)

        unchanged = self.database.get_workflow_execution(enqueued["id"])
        self.assertEqual(unchanged["landing"]["provider_target"]["resource_id"], "999")
        self.assertNotIn("intent_id", unchanged["landing"]["provider_target"])
        self.assertEqual(unchanged["landing"]["queue_state"], "queued")
        self.assertIsNone(unchanged["landing"]["provider_landing_id"])

    def test_activated_provider_effect_never_uses_a_rebound_capability(self) -> None:
        execution, _activation, bindings = self.start_activated_provider_execution(
            external_id="activated-effect-binding-pin"
        )
        landing, _gate = self.drive_approved_to_landing(execution)
        self.assertTrue(
            self.director().advance(landing["id"], expected_version=landing["version"])
        )
        enqueued = self.database.get_workflow_execution(execution["id"])
        self.control.configure_workflow_provider_intent(
            enqueued["id"],
            expected_version=enqueued["version"],
            head_ref="refs/heads/mgb/activated-effect-binding-pin",
            title="Prove activated provider authority",
            body="Exact activated workflow proposal.",
            draft=False,
            configured_by_handle="operator",
        )
        pinned = bindings["refs.publish"]
        self.database.unbind_project_capability(
            pinned["id"],
            expected_version=pinned["version"],
            unbound_by=self.user["id"],
        )
        replacement = self.database.bind_project_capability(
            project_key="workflow-project",
            capability_name="refs.publish",
            capability_version=1,
            sidecar_name="activated-github",
            mapping_name="primary",
            bound_by=self.user["id"],
        )
        self.assertNotEqual(replacement["id"], pinned["id"])

        current = self.database.get_workflow_execution(enqueued["id"])
        self.assertFalse(current["landing"]["provider_available"])
        self.assertFalse(
            self.director().advance(current["id"], expected_version=current["version"])
        )
        unchanged = self.database.get_workflow_execution(current["id"])
        self.assertEqual(unchanged["landing"]["provider_intent"]["effects"], {})

    def test_activated_provider_effect_stops_when_a_later_capability_is_unavailable(
        self,
    ) -> None:
        execution, _activation, bindings = self.start_activated_provider_execution(
            external_id="activated-effect-partial-capability"
        )
        landing, _gate = self.drive_approved_to_landing(execution)
        self.assertTrue(
            self.director().advance(landing["id"], expected_version=landing["version"])
        )
        enqueued = self.database.get_workflow_execution(execution["id"])
        self.control.configure_workflow_provider_intent(
            enqueued["id"],
            expected_version=enqueued["version"],
            head_ref="refs/heads/mgb/activated-effect-partial-capability",
            title="Prove activated provider authority",
            body="Do not dispatch a partial provider intent.",
            draft=False,
            configured_by_handle="operator",
        )
        later = bindings["change.open"]
        self.database.unbind_project_capability(
            later["id"],
            expected_version=later["version"],
            unbound_by=self.user["id"],
        )

        with self.assertRaisesRegex(
            ConflictError, "capability is unavailable: change.open"
        ):
            self.control.issue_workflow_provider_effect(
                enqueued["id"],
                expected_version=enqueued["version"],
                capability_name="refs.publish",
                issued_by_handle="operator",
            )

        unchanged = self.database.get_workflow_execution(enqueued["id"])
        self.assertEqual(unchanged["landing"]["provider_intent"]["effects"], {})

    def test_missing_effect_readback_is_retained_as_uncertain(self) -> None:
        execution, _activation, _bindings = self.start_activated_provider_execution(
            external_id="activated-effect-unproven"
        )
        landing, _gate = self.drive_approved_to_landing(execution)
        self.assertTrue(
            self.director().advance(landing["id"], expected_version=landing["version"])
        )
        enqueued = self.database.get_workflow_execution(execution["id"])
        self.control.configure_workflow_provider_intent(
            enqueued["id"],
            expected_version=enqueued["version"],
            head_ref="refs/heads/mgb/activated-effect-unproven",
            title="Prove activated provider authority",
            body="Exact activated workflow proposal.",
            draft=False,
            configured_by_handle="operator",
        )
        self.assertFalse(
            self.director().advance(
                enqueued["id"], expected_version=enqueued["version"]
            )
        )
        issued = self.database.get_workflow_execution(enqueued["id"])
        effect = issued["landing"]["provider_intent"]["effects"]["refs.publish"]
        self.complete_activated_provider_effect(effect, include_result=False)
        self.assertFalse(
            self.director().advance(issued["id"], expected_version=issued["version"])
        )

        uncertain = self.database.get_workflow_execution(issued["id"])
        publication = uncertain["landing"]["provider_intent"]["effects"]["refs.publish"]
        self.assertEqual(publication["state"], "uncertain")
        self.assertIsNone(publication["fact"])
        self.assertIsNone(uncertain["landing"]["provider_target"])
        self.assertEqual(
            uncertain["responsibility"]["reason"], "provider_effect_unresolved"
        )
        attention = ControlRoom(self.database).snapshot()["attention"]
        self.assertTrue(
            any(
                item["kind"] == "workflow.responsibility_unresolved"
                and item["workflow_execution_id"] == uncertain["id"]
                for item in attention
            )
        )

    def test_observed_provider_effect_mismatch_is_retained_and_blocks_target(
        self,
    ) -> None:
        execution, _activation, _bindings = self.start_activated_provider_execution(
            external_id="activated-effect-mismatch"
        )
        landing, _gate = self.drive_approved_to_landing(execution)
        self.assertTrue(
            self.director().advance(landing["id"], expected_version=landing["version"])
        )
        enqueued = self.database.get_workflow_execution(execution["id"])
        self.control.configure_workflow_provider_intent(
            enqueued["id"],
            expected_version=enqueued["version"],
            head_ref="refs/heads/mgb/activated-effect-mismatch",
            title="Prove activated provider authority",
            body="Retain a provider-interpreted issue closure.",
            draft=False,
            configured_by_handle="operator",
        )
        current = self.database.get_workflow_execution(enqueued["id"])
        self.assertFalse(
            self.director().advance(current["id"], expected_version=current["version"])
        )
        current = self.database.get_workflow_execution(current["id"])
        publication = current["landing"]["provider_intent"]["effects"]["refs.publish"]
        self.complete_activated_provider_effect(publication)
        self.assertFalse(
            self.director().advance(current["id"], expected_version=current["version"])
        )
        current = self.database.get_workflow_execution(current["id"])
        self.assertFalse(
            self.director().advance(current["id"], expected_version=current["version"])
        )
        current = self.database.get_workflow_execution(current["id"])
        change = current["landing"]["provider_intent"]["effects"]["change.open"]
        operation = self.database.get_service_operation(
            str(change["service_operation_id"])
        )
        self.assertEqual(
            operation["spec"]["parameters"]["expected_secondary_effects"], []
        )
        issue = "github:github.com/acme/widgets/issues/12"
        self.complete_activated_provider_effect(
            change,
            closure_references=(issue,),
        )
        self.assertFalse(
            self.director().advance(current["id"], expected_version=current["version"])
        )

        mismatched = self.database.get_workflow_execution(current["id"])
        effect = mismatched["landing"]["provider_intent"]["effects"]["change.open"]
        self.assertEqual(effect["state"], "confirmed")
        self.assertFalse(effect["conforms_intent"])
        self.assertEqual(effect["fact"]["closure_references"], [issue])
        self.assertEqual(effect["fact"]["secondary_effects"], [f"issue.close:{issue}"])
        self.assertIsNone(mismatched["landing"]["provider_target"])
        with self.assertRaisesRegex(ConflictError, "does not conform"):
            self.control.derive_workflow_provider_target(
                mismatched["id"], expected_version=mismatched["version"]
            )
        self.assertEqual(
            mismatched["responsibility"]["reason"], "provider_effect_mismatch"
        )
        self.assertFalse(
            self.director().advance(
                mismatched["id"], expected_version=mismatched["version"]
            )
        )
        attention = ControlRoom(self.database).snapshot()["attention"]
        mismatch_attention = next(
            item
            for item in attention
            if item["kind"] == "workflow.provider_effect_mismatch"
            and item["workflow_execution_id"] == mismatched["id"]
        )
        self.assertEqual(
            {
                key: mismatch_attention[key]
                for key in (
                    "kind",
                    "severity",
                    "subject_type",
                    "subject_id",
                    "workflow_execution_id",
                    "effect_id",
                    "capability_name",
                    "service_operation_id",
                )
            },
            {
                "kind": "workflow.provider_effect_mismatch",
                "severity": "action",
                "subject_type": "workflow_provider_effect",
                "subject_id": effect["id"],
                "workflow_execution_id": mismatched["id"],
                "effect_id": effect["id"],
                "capability_name": "change.open",
                "service_operation_id": effect["service_operation_id"],
            },
        )

    def test_activated_provider_target_rejects_an_unselected_merge_method(self) -> None:
        execution, _activation, _bindings = self.start_activated_provider_execution(
            external_id="activated-merge-method"
        )
        landing, _gate = self.drive_approved_to_landing(execution)
        self.assertTrue(
            self.director().advance(landing["id"], expected_version=landing["version"])
        )
        enqueued = self.database.get_workflow_execution(execution["id"])

        with self.assertRaisesRegex(ConflictError, "differs from its activation"):
            self.control.configure_workflow_provider_landing(
                enqueued["id"],
                expected_version=enqueued["version"],
                resource_id="42",
                merge_method="merge",
                configured_by_handle="operator",
            )

        self.assertIsNone(
            self.database.get_workflow_execution(enqueued["id"])["landing"][
                "provider_target"
            ]
        )

    def test_activated_landing_requires_exact_tree_proof_before_completion(
        self,
    ) -> None:
        enqueued, gate, activation, bindings = self.activated_provider_landing(
            external_id="activated-landing-proof"
        )
        self.assertFalse(
            self.director().advance(
                enqueued["id"], expected_version=enqueued["version"]
            )
        )
        claimed = self.database.get_workflow_execution(enqueued["id"])
        self.assertFalse(
            self.director().advance(claimed["id"], expected_version=claimed["version"])
        )
        awaiting = self.database.get_workflow_execution(enqueued["id"])
        issued = self.control.get_provider_landing(
            awaiting["landing"]["provider_landing_id"]
        )
        self.assertEqual(issued["operation"]["spec"]["parameters"]["draft"], False)
        expected_tree = self.database.get_gate_policy(gate["policy_id"])[
            "tree_revision"
        ]
        self.assertEqual(
            issued["provider_landing"]["capability_binding_id"],
            bindings["landing.invoke"]["id"],
        )
        self.complete_activated_landing_operation(
            issued,
            expected_tree=expected_tree,
            observed_tree=expected_tree,
        )

        self.assertFalse(
            self.director().advance(
                awaiting["id"], expected_version=awaiting["version"]
            )
        )
        landed = self.database.get_workflow_execution(awaiting["id"])
        proof = landed["landing"]["proof"]
        self.assertEqual(proof["status"], "conformant")
        self.assertEqual(proof["merge_method"], "squash")
        self.assertEqual(proof["expected_tree"], expected_tree)
        self.assertEqual(proof["readback"]["landing_tree"], expected_tree)
        self.assertEqual(
            proof["workflow_activation_version_id"],
            activation["workflow_activation_version_id"],
        )
        self.assertEqual(
            proof["workflow_policy_sha256"], activation["policy"]["content_sha256"]
        )
        self.assertIsNone(landed["landing"]["target_hold"])
        self.assertTrue(
            self.director().advance(landed["id"], expected_version=landed["version"])
        )

    def test_activated_landing_accepts_provider_trimmed_terminal_newline(self) -> None:
        body = "Exact activated workflow proposal.\n"
        enqueued, gate, _activation, _bindings = self.activated_provider_landing(
            external_id="activated-landing-trailing-newline",
            body=body,
        )
        self.assertFalse(
            self.director().advance(
                enqueued["id"], expected_version=enqueued["version"]
            )
        )
        claimed = self.database.get_workflow_execution(enqueued["id"])
        self.assertFalse(
            self.director().advance(claimed["id"], expected_version=claimed["version"])
        )
        awaiting = self.database.get_workflow_execution(enqueued["id"])
        issued = self.control.get_provider_landing(
            awaiting["landing"]["provider_landing_id"]
        )
        expected_tree = self.database.get_gate_policy(gate["policy_id"])[
            "tree_revision"
        ]
        self.complete_activated_landing_operation(
            issued,
            expected_tree=expected_tree,
            observed_tree=expected_tree,
            readback_overrides={
                "landing_commit_message": (
                    "Prove activated provider authority\n\n" + body.rstrip("\n")
                )
            },
        )

        self.assertFalse(
            self.director().advance(
                awaiting["id"], expected_version=awaiting["version"]
            )
        )
        landed = self.database.get_workflow_execution(awaiting["id"])
        self.assertEqual(landed["landing"]["proof"]["status"], "conformant")
        self.assertIsNone(landed["landing"]["target_hold"])

    def test_activated_landing_accepts_all_provider_trimmed_terminal_newlines(
        self,
    ) -> None:
        body = "Exact activated workflow proposal.\n\n"
        enqueued, gate, _activation, _bindings = self.activated_provider_landing(
            external_id="activated-landing-multiple-trailing-newlines",
            body=body,
        )
        self.assertFalse(
            self.director().advance(
                enqueued["id"], expected_version=enqueued["version"]
            )
        )
        claimed = self.database.get_workflow_execution(enqueued["id"])
        self.assertFalse(
            self.director().advance(claimed["id"], expected_version=claimed["version"])
        )
        awaiting = self.database.get_workflow_execution(enqueued["id"])
        issued = self.control.get_provider_landing(
            awaiting["landing"]["provider_landing_id"]
        )
        expected_tree = self.database.get_gate_policy(gate["policy_id"])[
            "tree_revision"
        ]
        self.complete_activated_landing_operation(
            issued,
            expected_tree=expected_tree,
            observed_tree=expected_tree,
            readback_overrides={
                "landing_commit_message": (
                    "Prove activated provider authority\n\n" + body.rstrip("\n")
                )
            },
        )

        self.assertFalse(
            self.director().advance(
                awaiting["id"], expected_version=awaiting["version"]
            )
        )
        landed = self.database.get_workflow_execution(awaiting["id"])
        self.assertEqual(landed["landing"]["proof"]["status"], "conformant")
        self.assertIsNone(landed["landing"]["target_hold"])

    def test_activated_landing_accepts_a_title_only_commit_message(self) -> None:
        enqueued, gate, _activation, _bindings = self.activated_provider_landing(
            external_id="activated-landing-title-only",
            body="",
        )
        self.assertFalse(
            self.director().advance(
                enqueued["id"], expected_version=enqueued["version"]
            )
        )
        claimed = self.database.get_workflow_execution(enqueued["id"])
        self.assertFalse(
            self.director().advance(claimed["id"], expected_version=claimed["version"])
        )
        awaiting = self.database.get_workflow_execution(enqueued["id"])
        issued = self.control.get_provider_landing(
            awaiting["landing"]["provider_landing_id"]
        )
        expected_tree = self.database.get_gate_policy(gate["policy_id"])[
            "tree_revision"
        ]
        self.complete_activated_landing_operation(
            issued,
            expected_tree=expected_tree,
            observed_tree=expected_tree,
            readback_overrides={
                "landing_commit_message": "Prove activated provider authority"
            },
        )

        self.assertFalse(
            self.director().advance(
                awaiting["id"], expected_version=awaiting["version"]
            )
        )
        landed = self.database.get_workflow_execution(awaiting["id"])
        self.assertEqual(landed["landing"]["proof"]["status"], "conformant")
        self.assertIsNone(landed["landing"]["target_hold"])

    def test_activated_landing_preserves_internal_bytes_before_terminal_newline(
        self,
    ) -> None:
        body = "Exact activated workflow proposal.\n"
        enqueued, gate, _activation, _bindings = self.activated_provider_landing(
            external_id="activated-landing-internal-message-change",
            body=body,
        )
        self.assertFalse(
            self.director().advance(
                enqueued["id"], expected_version=enqueued["version"]
            )
        )
        claimed = self.database.get_workflow_execution(enqueued["id"])
        self.assertFalse(
            self.director().advance(claimed["id"], expected_version=claimed["version"])
        )
        awaiting = self.database.get_workflow_execution(enqueued["id"])
        issued = self.control.get_provider_landing(
            awaiting["landing"]["provider_landing_id"]
        )
        expected_tree = self.database.get_gate_policy(gate["policy_id"])[
            "tree_revision"
        ]
        self.complete_activated_landing_operation(
            issued,
            expected_tree=expected_tree,
            observed_tree=expected_tree,
            readback_overrides={
                "landing_commit_message": (
                    "Prove activated provider authority\n\n"
                    "Exact activated workflow proposal changed."
                )
            },
        )

        self.assertFalse(
            self.director().advance(
                awaiting["id"], expected_version=awaiting["version"]
            )
        )
        landed = self.database.get_workflow_execution(awaiting["id"])
        self.assertEqual(landed["landing"]["proof"]["status"], "mismatch")
        self.assertEqual(
            landed["landing"]["proof"]["reasons"],
            ["landing_commit_message_mismatch"],
        )
        self.assertEqual(landed["landing"]["target_hold"]["state"], "open")

    def test_activated_landing_requires_first_parent_message_and_effect_proof(
        self,
    ) -> None:
        enqueued, gate, _activation, _bindings = self.activated_provider_landing(
            external_id="activated-landing-first-parent"
        )
        self.assertFalse(
            self.director().advance(
                enqueued["id"], expected_version=enqueued["version"]
            )
        )
        claimed = self.database.get_workflow_execution(enqueued["id"])
        self.assertFalse(
            self.director().advance(claimed["id"], expected_version=claimed["version"])
        )
        awaiting = self.database.get_workflow_execution(enqueued["id"])
        issued = self.control.get_provider_landing(
            awaiting["landing"]["provider_landing_id"]
        )
        expected_tree = self.database.get_gate_policy(gate["policy_id"])[
            "tree_revision"
        ]
        self.complete_activated_landing_operation(
            issued,
            expected_tree=expected_tree,
            observed_tree=expected_tree,
            readback_overrides={
                "landing_revision": "e" * 40,
                "first_parent_status": "absent",
                "landing_commit_message": "Provider-selected message",
                "closure_references": ["github:github.com/acme/widgets/issues/12"],
                "secondary_effects": [
                    "issue.close:github:github.com/acme/widgets/issues/12"
                ],
            },
        )

        self.assertFalse(
            self.director().advance(
                awaiting["id"], expected_version=awaiting["version"]
            )
        )
        landed = self.database.get_workflow_execution(awaiting["id"])
        self.assertEqual(landed["landing"]["proof"]["status"], "mismatch")
        self.assertEqual(
            landed["landing"]["proof"]["reasons"],
            [
                "landing_first_parent_absent",
                "landing_commit_message_mismatch",
                "unexpected_secondary_effects",
            ],
        )
        self.assertEqual(landed["landing"]["target_hold"]["state"], "open")

    def test_activated_landing_records_truncated_first_parent_proof(self) -> None:
        enqueued, gate, _activation, _bindings = self.activated_provider_landing(
            external_id="activated-landing-truncated-first-parent"
        )
        self.assertFalse(
            self.director().advance(
                enqueued["id"], expected_version=enqueued["version"]
            )
        )
        claimed = self.database.get_workflow_execution(enqueued["id"])
        self.assertFalse(
            self.director().advance(claimed["id"], expected_version=claimed["version"])
        )
        awaiting = self.database.get_workflow_execution(enqueued["id"])
        issued = self.control.get_provider_landing(
            awaiting["landing"]["provider_landing_id"]
        )
        expected_tree = self.database.get_gate_policy(gate["policy_id"])[
            "tree_revision"
        ]
        self.complete_activated_landing_operation(
            issued,
            expected_tree=expected_tree,
            observed_tree=expected_tree,
            readback_overrides={
                "landing_revision": "e" * 40,
                "first_parent_status": "truncated",
            },
        )

        self.assertFalse(
            self.director().advance(
                awaiting["id"], expected_version=awaiting["version"]
            )
        )
        landed = self.database.get_workflow_execution(awaiting["id"])
        self.assertEqual(landed["landing"]["proof"]["status"], "mismatch")
        self.assertEqual(
            landed["landing"]["proof"]["reasons"],
            ["landing_first_parent_truncated"],
        )
        self.assertEqual(landed["landing"]["target_hold"]["state"], "open")

    def test_activated_closeout_retains_and_ages_one_deferred_obligation(
        self,
    ) -> None:
        completion = self.complete_activated_to_closeout(
            external_id="activated-closeout-obligation"
        )

        self.assertFalse(
            self.director().advance(
                completion["id"], expected_version=completion["version"]
            )
        )
        waiting = self.database.get_workflow_execution(completion["id"])
        self.assertEqual(waiting["responsibility"]["reason"], "closeout_declaration")
        self.assertIsNone(waiting["closeout"])

        deadline = (
            datetime.fromisoformat(self.database.now()) + timedelta(days=2)
        ).isoformat()
        declaration = WorkflowCloseoutDeclaration.from_mapping(
            {
                "schema_version": 1,
                "obligations": [
                    {
                        "kind": "deferred_validation",
                        "obligation": "tests",
                        "deadline": deadline,
                        "reason": (
                            "Run the longer cross-platform validation after the "
                            "primary delivery closes."
                        ),
                    }
                ],
            }
        )
        self.database.create_user("other-owner", "Other Owner")
        with self.assertRaisesRegex(ConflictError, "activation owner"):
            self.control.declare_workflow_closeout(
                waiting["id"],
                expected_version=waiting["version"],
                declaration=declaration,
                declared_by_handle="other-owner",
            )

        recorded = self.control.declare_workflow_closeout(
            waiting["id"],
            expected_version=waiting["version"],
            declaration=declaration,
            declared_by_handle="operator",
        )
        repeated = self.control.declare_workflow_closeout(
            waiting["id"],
            expected_version=waiting["version"],
            declaration=declaration,
            declared_by_handle="operator",
        )
        self.assertEqual(repeated, recorded)
        self.assertEqual(recorded["content_sha256"], declaration.digest)
        self.assertEqual(recorded["obligations"][0]["state"], "open")
        self.assertEqual(recorded["obligations"][0]["deadline_state"], "pending")
        self.assertEqual(recorded["obligations"][0]["baseline_gate"], "validation:unit")
        self.assertIsNotNone(recorded["obligations"][0]["baseline_evidence_id"])
        self.assertEqual(
            self.control.list_workflow_closeout_obligations(
                execution_id=waiting["id"], open_only=True, limit=1
            ),
            recorded["obligations"],
        )
        with self.assertRaisesRegex(ValidationError, "limit"):
            self.database.list_workflow_closeout_obligations(limit=0)
        with self.assertRaisesRegex(ValidationError, "open_only"):
            self.database.list_workflow_closeout_obligations(  # type: ignore[arg-type]
                open_only="yes"
            )

        self.assertTrue(
            self.director().advance(waiting["id"], expected_version=waiting["version"])
        )
        finished = self.database.get_workflow_execution(waiting["id"])
        self.assertEqual(finished["state"], "completed")
        self.assertEqual(finished["closeout"]["summary"], "closed, 1 open")
        self.assertEqual(finished["closeout"]["closed_at"], finished["finished_at"])
        self.assertEqual(finished["closeout"]["open_obligation_count"], 1)
        self.assertEqual(finished["closeout"]["overdue_obligation_count"], 0)
        self.assertEqual(finished["closeout"]["facts"]["primary_landing"], "conformant")
        self.assertEqual(
            finished["closeout"]["facts"]["proposal_metadata"], "conformant"
        )
        self.assertEqual(finished["closeout"]["facts"]["proposal_closure"], "closed")
        self.assertEqual(finished["closeout"]["facts"]["replication"], "not_required")
        self.assertEqual(finished["closeout"]["facts"]["tracker"], "not_required")
        self.assertEqual(finished["responsibility"]["holder"], "owner")
        self.assertEqual(finished["responsibility"]["reason"], "closeout_obligation")

        obligation = finished["closeout"]["obligations"][0]
        self.assertEqual(
            self.control.get_workflow_closeout_obligation(obligation["id"]),
            obligation,
        )
        after_deadline = (
            datetime.fromisoformat(obligation["deadline"].replace("Z", "+00:00"))
            + timedelta(seconds=1)
        ).isoformat()
        with mock.patch.object(self.database, "now", return_value=after_deadline):
            overdue = self.database.get_workflow_execution(finished["id"])
            self.assertEqual(overdue["closeout"]["overdue_obligation_count"], 1)
            self.assertEqual(
                overdue["closeout"]["obligations"][0]["deadline_state"], "overdue"
            )
            snapshot = ControlRoom(self.database).snapshot(history_limit=0)
            attention = snapshot["attention"]
        self.assertIn(
            finished["id"], {workflow["id"] for workflow in snapshot["workflows"]}
        )
        self.assertTrue(
            any(
                item["kind"] == "workflow.closeout_obligation_overdue"
                and item["subject_id"] == obligation["id"]
                for item in attention
            )
        )
        self.assertNotIn(declaration.obligations[0].reason, canonical_json(snapshot))

        with self.assertRaisesRegex(ConflictError, "activation owner"):
            self.control.resolve_workflow_closeout_obligation(
                obligation["id"],
                expected_version=obligation["version"],
                resolution="The bounded follow-up completed.",
                resolved_by_handle="other-owner",
            )
        with self.assertRaisesRegex(ValidationError, "must not be blank"):
            self.control.resolve_workflow_closeout_obligation(
                obligation["id"],
                expected_version=obligation["version"],
                resolution=" \n ",
                resolved_by_handle="operator",
            )
        resolved = self.control.resolve_workflow_closeout_obligation(
            obligation["id"],
            expected_version=obligation["version"],
            resolution="The bounded follow-up completed.",
            resolved_by_handle="operator",
        )
        self.assertEqual(resolved["state"], "resolved")
        self.assertEqual(resolved["resolution"], "The bounded follow-up completed.")
        closed = self.database.get_workflow_execution(finished["id"])
        self.assertEqual(closed["closeout"]["summary"], "closed")
        self.assertEqual(closed["closeout"]["open_obligation_count"], 0)
        self.assertEqual(closed["responsibility"]["status"], "terminal")

    def test_closeout_declaration_rejects_waiver_or_past_deadline(self) -> None:
        completion = self.complete_activated_to_closeout(
            external_id="activated-closeout-invalid"
        )
        now = datetime.fromisoformat(self.database.now())
        cases = (
            (
                "policy obligation",
                {
                    "kind": "deferred_validation",
                    "obligation": "mutation",
                    "deadline": (now + timedelta(days=1)).isoformat(),
                    "reason": "This obligation is not in the portable policy.",
                },
            ),
            (
                "future",
                {
                    "kind": "deferred_validation",
                    "obligation": "tests",
                    "deadline": (now - timedelta(seconds=1)).isoformat(),
                    "reason": "A past deadline cannot be declared.",
                },
            ),
        )
        for message, obligation in cases:
            with (
                self.subTest(message=message),
                self.assertRaisesRegex(ConflictError, message),
            ):
                self.control.declare_workflow_closeout(
                    completion["id"],
                    expected_version=completion["version"],
                    declaration=WorkflowCloseoutDeclaration.from_mapping(
                        {"schema_version": 1, "obligations": [obligation]}
                    ),
                    declared_by_handle="operator",
                )

        unchanged = self.database.get_workflow_execution(completion["id"])
        self.assertIsNone(unchanged["closeout"])

    def test_activated_closeout_with_no_obligations_is_plain_closed(self) -> None:
        completion = self.complete_activated_to_closeout(
            external_id="activated-closeout-empty"
        )
        declaration = WorkflowCloseoutDeclaration.from_mapping(
            {"schema_version": 1, "obligations": []}
        )
        self.control.declare_workflow_closeout(
            completion["id"],
            expected_version=completion["version"],
            declaration=declaration,
            declared_by_handle="operator",
        )

        self.assertTrue(
            self.director().advance(
                completion["id"], expected_version=completion["version"]
            )
        )
        finished = self.database.get_workflow_execution(completion["id"])
        self.assertEqual(finished["closeout"]["summary"], "closed")
        self.assertEqual(finished["closeout"]["open_obligation_count"], 0)
        self.assertEqual(finished["responsibility"]["status"], "terminal")

    def test_closeout_rejects_provider_metadata_drift_without_partial_completion(
        self,
    ) -> None:
        completion = self.complete_activated_to_closeout(
            external_id="activated-closeout-metadata-drift",
            readback_overrides={"title": "Provider-mutated title"},
        )
        declaration = WorkflowCloseoutDeclaration.from_mapping(
            {"schema_version": 1, "obligations": []}
        )
        self.control.declare_workflow_closeout(
            completion["id"],
            expected_version=completion["version"],
            declaration=declaration,
            declared_by_handle="operator",
        )

        with self.assertRaisesRegex(ConflictError, "readback differs from its intent"):
            self.database.complete_workflow_execution(
                completion["id"], expected_version=completion["version"]
            )

        unchanged = self.database.get_workflow_execution(completion["id"])
        self.assertEqual(unchanged["state"], "active")
        self.assertEqual(unchanged["stage"], "completion")
        self.assertEqual(unchanged["closeout"]["status"], "declared")
        self.assertIsNone(unchanged["closeout"].get("proof_id"))
        self.assertEqual(
            unchanged["landing"]["proof"]["readback"]["title"],
            "Provider-mutated title",
        )
        with self.database.connect() as connection:
            thread = connection.execute(
                "SELECT state FROM work_threads WHERE id = ?",
                (unchanged["work_thread_id"],),
            ).fetchone()
        self.assertIsNotNone(thread)
        self.assertEqual(thread["state"], "active")

    def test_wrong_landed_tree_is_retained_and_holds_the_target(self) -> None:
        enqueued, gate, _activation, _bindings = self.activated_provider_landing(
            external_id="activated-landing-mismatch"
        )
        self.assertFalse(
            self.director().advance(
                enqueued["id"], expected_version=enqueued["version"]
            )
        )
        claimed = self.database.get_workflow_execution(enqueued["id"])
        self.assertFalse(
            self.director().advance(claimed["id"], expected_version=claimed["version"])
        )
        awaiting = self.database.get_workflow_execution(enqueued["id"])
        issued = self.control.get_provider_landing(
            awaiting["landing"]["provider_landing_id"]
        )
        expected_tree = self.database.get_gate_policy(gate["policy_id"])[
            "tree_revision"
        ]
        self.complete_activated_landing_operation(
            issued,
            expected_tree=expected_tree,
            observed_tree="0" * 40,
        )

        self.assertFalse(
            self.director().advance(
                awaiting["id"], expected_version=awaiting["version"]
            )
        )
        landed = self.database.get_workflow_execution(awaiting["id"])
        self.assertEqual(landed["landing"]["proof"]["status"], "mismatch")
        self.assertEqual(
            landed["landing"]["proof"]["reasons"], ["landing_tree_mismatch"]
        )
        self.assertEqual(landed["landing"]["target_hold"]["state"], "open")

        snapshot = ControlRoom(self.database).snapshot()
        projected = next(
            item for item in snapshot["workflows"] if item["id"] == landed["id"]
        )
        self.assertEqual(projected["landing_proof_status"], "mismatch")
        self.assertEqual(
            projected["landing_target_hold_id"],
            landed["landing"]["target_hold"]["id"],
        )
        self.assertIn(
            "workflow.landing_target_held",
            {
                item["kind"]
                for item in snapshot["attention"]
                if item.get("workflow_execution_id") == landed["id"]
            },
        )
        self.assertTrue(
            self.director().advance(landed["id"], expected_version=landed["version"])
        )
        ruled = self.database.get_workflow_execution(landed["id"])
        self.assertEqual(ruled["stage"], "landing")
        self.assertEqual(ruled["rulings"][-1]["kind"], "landing_authority_mismatch")
        holds = self.control.list_integration_target_holds(open_only=True)
        self.assertEqual(len(holds), 1)
        self.assertEqual(holds[0], landed["landing"]["target_hold"])
        self.database.create_user("other-owner", "Other Owner")
        with self.assertRaisesRegex(ConflictError, "activation owner"):
            self.control.resolve_workflow_ruling(
                ruled["rulings"][-1]["id"],
                expected_version=ruled["rulings"][-1]["version"],
                decision="cancel",
                resolved_by_handle="other-owner",
            )
        self.control.resolve_workflow_ruling(
            ruled["rulings"][-1]["id"],
            expected_version=ruled["rulings"][-1]["version"],
            decision="cancel",
            resolved_by_handle="operator",
        )
        cancelled = self.database.get_workflow_execution(ruled["id"])
        self.assertEqual(cancelled["state"], "cancelled")
        self.assertEqual(cancelled["responsibility"]["holder"], "owner")
        self.assertEqual(cancelled["responsibility"]["reason"], "landing_target_hold")
        held_snapshot = ControlRoom(self.database).snapshot()
        self.assertTrue(
            any(
                item["kind"] == "workflow.landing_target_held"
                and item["workflow_execution_id"] == cancelled["id"]
                for item in held_snapshot["attention"]
            )
        )
        with self.assertRaisesRegex(ConflictError, "activation owner"):
            self.control.lift_integration_target_hold(
                holds[0]["id"],
                expected_version=holds[0]["version"],
                lifted_by_handle="other-owner",
            )
        lifted = self.control.lift_integration_target_hold(
            holds[0]["id"],
            expected_version=holds[0]["version"],
            lifted_by_handle="operator",
        )
        self.assertEqual(lifted["state"], "lifted")
        self.assertEqual(lifted["lifted_by"], "operator")
        self.assertEqual(self.control.list_integration_target_holds(open_only=True), [])

    def test_workflow_requester_may_hold_a_target_but_only_owner_may_lift(self) -> None:
        coordinator = self.database.create_user(
            "workflow-coordinator", "Workflow Coordinator"
        )
        unrelated = self.database.create_user("hold-outsider", "Hold Outsider")
        execution, _activation, _bindings = self.start_activated_provider_execution(
            external_id="coordinator-target-hold",
            requested_by=coordinator["id"],
        )
        landing, _gate = self.drive_approved_to_landing(execution)
        self.assertTrue(
            self.director().advance(landing["id"], expected_version=landing["version"])
        )
        enqueued = self.database.get_workflow_execution(execution["id"])
        self.control.configure_workflow_provider_intent(
            enqueued["id"],
            expected_version=enqueued["version"],
            head_ref="refs/heads/mgb/coordinator-target-hold",
            title="Prove activated provider authority",
            body="Do not issue provider effects while this target is held.",
            draft=False,
            configured_by_handle="operator",
        )
        enqueued = self.database.get_workflow_execution(execution["id"])

        with self.assertRaisesRegex(ConflictError, "requester or activation owner"):
            self.control.place_integration_target_hold(
                enqueued["id"],
                expected_execution_version=enqueued["version"],
                reason_summary="A post-landing regression needs owner review.",
                placed_by_handle=unrelated["handle"],
                idempotency_key="target-hold-outsider",
            )
        hold = self.control.place_integration_target_hold(
            enqueued["id"],
            expected_execution_version=enqueued["version"],
            reason_summary="A post-landing regression needs owner review.",
            placed_by_handle=coordinator["handle"],
            idempotency_key="target-hold-coordinator",
        )
        self.assertEqual(hold["placement_kind"], "coordinator")
        self.assertEqual(hold["reason"], "post_landing_regression")
        self.assertEqual(hold["placed_by"], "workflow-coordinator")
        self.assertIsNone(hold["landing_proof_id"])
        self.assertEqual(
            self.control.place_integration_target_hold(
                enqueued["id"],
                expected_execution_version=enqueued["version"],
                reason_summary="A post-landing regression needs owner review.",
                placed_by_handle=coordinator["handle"],
                idempotency_key="target-hold-coordinator",
            ),
            hold,
        )
        with self.assertRaisesRegex(ConflictError, "idempotency"):
            self.control.place_integration_target_hold(
                enqueued["id"],
                expected_execution_version=enqueued["version"],
                reason_summary="A different concern cannot reuse the authority.",
                placed_by_handle=coordinator["handle"],
                idempotency_key="target-hold-coordinator",
            )
        projected = self.database.get_workflow_execution(enqueued["id"])
        self.assertEqual(projected["landing"]["target_hold"], hold)
        self.assertEqual(projected["responsibility"]["holder"], "owner")
        self.assertEqual(projected["responsibility"]["reason"], "landing_target_hold")
        self.assertFalse(
            self.director().advance(
                projected["id"], expected_version=projected["version"]
            )
        )
        paused = self.database.get_workflow_execution(enqueued["id"])
        self.assertEqual(paused["landing"]["provider_intent"]["effects"], {})

        with self.assertRaisesRegex(ConflictError, "activation owner"):
            self.control.lift_integration_target_hold(
                hold["id"],
                expected_version=hold["version"],
                lifted_by_handle=coordinator["handle"],
            )
        lifted = self.control.lift_integration_target_hold(
            hold["id"],
            expected_version=hold["version"],
            lifted_by_handle="operator",
        )
        self.assertEqual(lifted["state"], "lifted")
        self.assertEqual(lifted["lifted_by"], "operator")
        self.assertFalse(
            self.director().advance(paused["id"], expected_version=paused["version"])
        )
        resumed = self.database.get_workflow_execution(enqueued["id"])
        self.assertEqual(
            set(resumed["landing"]["provider_intent"]["effects"]),
            {"refs.publish"},
        )
        later = self.control.place_integration_target_hold(
            resumed["id"],
            expected_execution_version=resumed["version"],
            reason_summary="A later regression has separate hold identity.",
            placed_by_handle=coordinator["handle"],
            idempotency_key="target-hold-later",
        )
        self.assertNotEqual(later["id"], hold["id"])
        self.assertEqual(
            self.control.place_integration_target_hold(
                resumed["id"],
                expected_execution_version=resumed["version"],
                reason_summary="A post-landing regression needs owner review.",
                placed_by_handle=coordinator["handle"],
                idempotency_key="target-hold-coordinator",
            ),
            lifted,
        )

    def test_two_projects_reconcile_lost_receipts_and_isolate_target_holds(
        self,
    ) -> None:
        mgb_execution, mgb_activation, mgb_bindings = (
            self.start_activated_provider_execution(external_id="m18-portable-mgb")
        )
        ik_execution, ik_activation, ik_bindings = (
            self.start_imitation_krab_activated_execution(
                policy_name=mgb_activation["policy"]["name"],
                policy_sha256=mgb_activation["policy"]["content_sha256"],
                external_id="IK-PORTABLE-1",
            )
        )
        self.assertEqual(mgb_activation["policy"]["id"], ik_activation["policy"]["id"])
        self.assertEqual(
            mgb_activation["policy"]["content_sha256"],
            ik_activation["policy"]["content_sha256"],
        )
        self.assertNotEqual(
            mgb_activation["workflow_configuration_version_id"],
            ik_activation["workflow_configuration_version_id"],
        )
        self.assertNotEqual(
            mgb_activation["content_sha256"], ik_activation["content_sha256"]
        )
        self.assertEqual(mgb_activation["spec"]["resources"]["review_rounds"], 2)
        self.assertEqual(ik_activation["spec"]["resources"]["review_rounds"], 1)
        self.assertTrue(
            {binding["id"] for binding in mgb_bindings.values()}.isdisjoint(
                {binding["id"] for binding in ik_bindings.values()}
            )
        )

        mgb_landing, mgb_gate = self.drive_approved_to_landing(mgb_execution)
        ik_landing, ik_gate = self.drive_approved_to_landing(ik_execution)
        project_cases = (
            (
                "mgb",
                mgb_landing,
                mgb_gate,
                mgb_bindings,
                "refs/heads/mgb/m18-portable-mgb",
                "Prove activated provider authority",
                "42",
                "0" * 40,
            ),
            (
                "ik",
                ik_landing,
                ik_gate,
                ik_bindings,
                "refs/heads/ik/m18-portable-ik",
                "Keep the health probe contract exact",
                "84",
                "1" * 40,
            ),
        )
        targets: list[tuple[str, dict[str, object], dict[str, object], str]] = []
        for (
            label,
            landing,
            gate,
            bindings,
            head_ref,
            title,
            change_id,
            wrong_tree,
        ) in project_cases:
            with self.subTest(project=label, phase="provider-effects"):
                self.assertTrue(
                    self.director().advance(
                        landing["id"], expected_version=landing["version"]
                    )
                )
                enqueued = self.database.get_workflow_execution(landing["id"])
                self.control.configure_workflow_provider_intent(
                    enqueued["id"],
                    expected_version=enqueued["version"],
                    head_ref=head_ref,
                    title=title,
                    body=f"Exact {label} project-local proposal.",
                    draft=False,
                    configured_by_handle="operator",
                )
                targeted = self.drive_activated_provider_effects_with_interruption(
                    enqueued,
                    bindings=bindings,
                    change_id=change_id,
                    owner_suffix=label,
                )
                targets.append((label, targeted, gate, wrong_tree))

        held: dict[str, dict[str, object]] = {}
        for label, targeted, gate, wrong_tree in targets:
            with self.subTest(project=label, phase="landing-hold"):
                self.assertFalse(
                    self.director().advance(
                        targeted["id"], expected_version=targeted["version"]
                    )
                )
                claimed = self.database.get_workflow_execution(targeted["id"])
                self.assertFalse(
                    self.director().advance(
                        claimed["id"], expected_version=claimed["version"]
                    )
                )
                awaiting = self.database.get_workflow_execution(targeted["id"])
                issued = self.control.get_provider_landing(
                    awaiting["landing"]["provider_landing_id"]
                )
                expected_tree = self.database.get_gate_policy(gate["policy_id"])[
                    "tree_revision"
                ]
                self.complete_activated_landing_operation(
                    issued,
                    expected_tree=expected_tree,
                    observed_tree=wrong_tree,
                )
                self.assertFalse(
                    self.director().advance(
                        awaiting["id"], expected_version=awaiting["version"]
                    )
                )
                landed = self.database.get_workflow_execution(awaiting["id"])
                self.assertEqual(landed["landing"]["proof"]["status"], "mismatch")
                self.assertEqual(landed["landing"]["target_hold"]["state"], "open")
                held[label] = landed["landing"]["target_hold"]

        self.assertNotEqual(
            held["mgb"]["integration_ref_id"], held["ik"]["integration_ref_id"]
        )
        open_holds = self.control.list_integration_target_holds(open_only=True)
        self.assertEqual(
            {hold["id"] for hold in open_holds},
            {held["mgb"]["id"], held["ik"]["id"]},
        )
        ik_before = dict(held["ik"])
        lifted = self.control.lift_integration_target_hold(
            held["mgb"]["id"],
            expected_version=held["mgb"]["version"],
            lifted_by_handle="operator",
        )
        self.assertEqual(lifted["state"], "lifted")
        remaining = self.control.list_integration_target_holds(open_only=True)
        self.assertEqual(remaining, [ik_before])
        all_holds = {
            hold["id"]: hold
            for hold in self.control.list_integration_target_holds(open_only=False)
        }
        self.assertEqual(all_holds[held["mgb"]["id"]]["state"], "lifted")
        self.assertEqual(all_holds[held["ik"]["id"]], ik_before)

        snapshot = ControlRoom(self.database).snapshot()
        held_workflows = {
            item["workflow_execution_id"]
            for item in snapshot["attention"]
            if item["kind"] == "workflow.landing_target_held"
        }
        self.assertEqual(held_workflows, {ik_execution["id"]})

    def test_missing_authoritative_landing_readback_is_uncertain_and_held(self) -> None:
        enqueued, _gate, _activation, _bindings = self.activated_provider_landing(
            external_id="activated-landing-unproven"
        )
        self.assertFalse(
            self.director().advance(
                enqueued["id"], expected_version=enqueued["version"]
            )
        )
        claimed = self.database.get_workflow_execution(enqueued["id"])
        self.assertFalse(
            self.director().advance(claimed["id"], expected_version=claimed["version"])
        )
        awaiting = self.database.get_workflow_execution(enqueued["id"])
        issued = self.control.get_provider_landing(
            awaiting["landing"]["provider_landing_id"]
        )
        self.complete_provider_operation(
            issued, outcome="succeeded", observed_revision="f" * 40
        )

        self.assertFalse(
            self.director().advance(
                awaiting["id"], expected_version=awaiting["version"]
            )
        )
        landed = self.database.get_workflow_execution(awaiting["id"])
        self.assertEqual(landed["landing"]["proof"]["status"], "uncertain")
        self.assertEqual(
            landed["landing"]["proof"]["reasons"],
            ["authoritative_readback_missing"],
        )
        self.assertEqual(
            landed["landing"]["target_hold"]["reason"], "landing_uncertain"
        )

    def test_activated_provider_landing_waits_for_every_dependency(self) -> None:
        enqueued, _gate, _activation, _bindings = self.activated_provider_landing(
            external_id="activated-provider-dependency"
        )
        current = self.database.get_workflow_execution(enqueued["id"])
        prerequisite = self.database.import_work_item(
            project_key="workflow-project",
            envelope=WorkItemEnvelope.from_mapping(
                {
                    "schema_version": 1,
                    "source": "manual",
                    "external_id": "activated-provider-prerequisite",
                    "source_updated_at": "2026-10-23T14:00:00Z",
                    "title": "Land the activated prerequisite first",
                    "brief": "This item deliberately remains unlanded.",
                }
            ),
            imported_by=self.user["id"],
        )
        self.control.add_landing_dependency(
            current["work_item_id"],
            prerequisite["id"],
            created_by_handle="operator",
        )
        blocked = self.database.get_workflow_execution(current["id"])
        self.assertTrue(blocked["landing"]["gates_ready"])
        self.assertEqual(blocked["landing"]["blocked_dependency_count"], 1)

        self.assertFalse(
            self.director().advance(blocked["id"], expected_version=blocked["version"])
        )

        unchanged = self.database.get_workflow_execution(blocked["id"])
        self.assertEqual(unchanged["landing"]["queue_state"], "queued")
        self.assertIsNone(unchanged["landing"]["owner_id"])
        self.assertIsNone(unchanged["landing"]["provider_landing_id"])

    def test_provider_landing_dispatch_requires_the_exact_target_and_owner(
        self,
    ) -> None:
        enqueued, _gate, _activation, _bindings = self.activated_provider_landing(
            external_id="activated-provider-dispatch-authority"
        )
        current = self.database.get_workflow_execution(enqueued["id"])
        self.assertFalse(
            self.director().advance(current["id"], expected_version=current["version"])
        )
        claimed = self.database.get_workflow_execution(current["id"])
        self.assertFalse(
            self.director().advance(claimed["id"], expected_version=claimed["version"])
        )
        awaiting = self.database.get_workflow_execution(current["id"])
        issued = self.control.get_provider_landing(
            awaiting["landing"]["provider_landing_id"]
        )
        operation = issued["operation"]
        bad_issued = {
            **issued,
            "operation": {
                **operation,
                "spec": {
                    **operation["spec"],
                    "target": {
                        **operation["spec"]["target"],
                        "resource_id": "999",
                    },
                },
            },
        }
        with (
            mock.patch.object(
                self.control, "get_provider_landing", return_value=bad_issued
            ),
            mock.patch.object(self.control, "execute_provider_landing") as execute,
            self.assertRaisesRegex(RuntimeError, "does not match workflow target"),
        ):
            self.director().advance(
                awaiting["id"], expected_version=awaiting["version"]
            )
        execute.assert_not_called()

        owner_id = f"workflow-{awaiting['id']}"
        with (
            mock.patch.object(
                self.control, "get_provider_landing", return_value=issued
            ),
            mock.patch.object(self.control, "execute_provider_landing") as execute,
        ):
            self.assertFalse(
                self.director().advance(
                    awaiting["id"], expected_version=awaiting["version"]
                )
            )
        execute.assert_called_once_with(
            awaiting["landing"]["provider_landing_id"],
            owner_id=owner_id,
            settled_by_handle="operator",
        )

    def test_manual_landing_receipt_closes_the_exact_workflow_atomically(self) -> None:
        landing, gate = self.drive_approved_to_landing(self.execution)

        self.assertTrue(
            self.director().advance(landing["id"], expected_version=landing["version"])
        )
        enqueued = self.database.get_workflow_execution(landing["id"])
        self.assertEqual(enqueued["stage"], "landing")
        self.assertEqual(enqueued["landing"]["mode"], "manual")
        self.assertEqual(enqueued["landing"]["candidate_id"], gate["candidate_id"])
        self.assertEqual(enqueued["landing"]["policy_id"], gate["policy_id"])
        self.assertEqual(enqueued["landing"]["queue_state"], "queued")
        self.assert_transition_event(
            enqueued["events"][-1],
            kind="workflow.landing_enqueued",
            from_stage="landing",
            to_stage="landing",
            from_round=0,
            to_round=0,
            metadata={
                "candidate_id": gate["candidate_id"],
                "policy_id": gate["policy_id"],
                "queue_item_id": enqueued["landing"]["queue_item_id"],
            },
        )

        issued = self.control.issue_workflow_manual_landing(
            enqueued["id"],
            expected_version=enqueued["version"],
            remote="origin",
            issued_by_handle="operator",
            result_store=self.results,
            candidate_store=self.candidates,
        )
        self.assertIn("nonce", issued)
        self.assertEqual(issued["queue_item_id"], enqueued["landing"]["queue_item_id"])
        self.assertEqual(issued["state"], "pending")

        recorded = self.control.record_landing_receipt(
            LandingReceiptRequest.from_mapping(
                {
                    "schema_version": 1,
                    "plan_id": issued["id"],
                    "request_sha256": issued["content_sha256"],
                    "nonce": issued["nonce"],
                    "outcome": "landed",
                    "observed_revision": issued["plan"]["head_revision"],
                }
            ).to_dict(),
            recorded_by_handle="operator",
        )
        self.assertEqual(recorded["queue_item"]["state"], "landed")

        self.assertTrue(
            self.director().advance(
                enqueued["id"], expected_version=enqueued["version"]
            )
        )
        completion = self.database.get_workflow_execution(enqueued["id"])
        self.assertEqual(completion["stage"], "completion")
        self.assertEqual(completion["landing"]["receipt_id"], recorded["receipt"]["id"])
        self.assertEqual(completion["landing"]["receipt_kind"], "manual")
        self.assert_transition_event(
            completion["events"][-1],
            kind="workflow.landing_recorded",
            from_stage="landing",
            to_stage="completion",
            from_round=0,
            to_round=0,
            metadata={
                "candidate_id": gate["candidate_id"],
                "policy_id": gate["policy_id"],
                "queue_item_id": enqueued["landing"]["queue_item_id"],
                "receipt_id": recorded["receipt"]["id"],
            },
        )

        replacement = self.director()
        self.assertTrue(
            replacement.advance(
                completion["id"], expected_version=completion["version"]
            )
        )
        finished = self.database.get_workflow_execution(completion["id"])
        self.assertEqual(
            (finished["state"], finished["stage"]), ("completed", "completion")
        )
        self.assertEqual(
            finished["completion"],
            {
                "execution_id": finished["id"],
                "queue_item_id": enqueued["landing"]["queue_item_id"],
                "receipt_id": recorded["receipt"]["id"],
                "outcome_entry_id": finished["events"][-1]["metadata"][
                    "outcome_entry_id"
                ],
                "candidate_id": gate["candidate_id"],
                "policy_id": gate["policy_id"],
                "observed_revision": issued["plan"]["head_revision"],
                "completed_by": "operator",
                "created_at": finished["finished_at"],
            },
        )

        self.assertEqual(
            finished["completion"]["receipt_id"], recorded["receipt"]["id"]
        )
        self.assertEqual(finished["completion"]["candidate_id"], gate["candidate_id"])
        self.assertEqual(
            finished["completion"]["outcome_entry_id"],
            finished["events"][-1]["metadata"]["outcome_entry_id"],
        )
        self.assert_transition_event(
            finished["events"][-1],
            kind="workflow.completed",
            from_stage="completion",
            to_stage="completion",
            from_round=0,
            to_round=0,
            metadata={
                "candidate_id": gate["candidate_id"],
                "policy_id": gate["policy_id"],
                "queue_item_id": enqueued["landing"]["queue_item_id"],
                "receipt_id": recorded["receipt"]["id"],
                "outcome_entry_id": finished["completion"]["outcome_entry_id"],
            },
        )
        shown_item = self.database.get_work_item(self.work_item["id"])
        self.assertEqual(shown_item["state"], "completed")
        self.assertEqual(
            shown_item["work_thread"]["events"][-1],
            {
                "sequence": 2,
                "kind": "work_thread.completed",
                "from_state": "active",
                "to_state": "completed",
                "actor": "operator",
                "metadata": {
                    "outcome_entry_id": finished["completion"]["outcome_entry_id"],
                    "landing_receipt_id": recorded["receipt"]["id"],
                    "workflow_execution_id": finished["id"],
                },
                "created_at": finished["completion"]["created_at"],
            },
        )
        producer = self.database.find_workflow_run(finished["id"], 0, "producer")
        memory = self.database.get_work_memory_for_run(producer["id"])
        outcome = memory["entries"][-1]
        self.assertEqual(
            set(outcome),
            {
                "id",
                "thread_id",
                "sequence",
                "content_sha256",
                "assignment_id",
                "author",
                "created_at",
                "schema_version",
                "kind",
                "summary",
                "details",
                "artifacts",
                "related_interaction_ids",
                "candidate_revision",
            },
        )
        self.assertEqual(outcome["kind"], "outcome")
        self.assertEqual(outcome["candidate_revision"], issued["plan"]["head_revision"])
        self.assertEqual(
            outcome["author"],
            {
                "type": "control_plane",
                "actor": "operator",
                "workflow_execution_id": finished["id"],
            },
        )

    def test_refold_required_opens_a_durable_operator_ruling(self) -> None:
        landing, _gate = self.drive_approved_to_landing(self.execution)
        self.assertTrue(
            self.director().advance(landing["id"], expected_version=landing["version"])
        )
        enqueued = self.database.get_workflow_execution(landing["id"])
        issued = self.control.issue_workflow_manual_landing(
            enqueued["id"],
            expected_version=enqueued["version"],
            remote="origin",
            issued_by_handle="operator",
            result_store=self.results,
            candidate_store=self.candidates,
        )
        recorded = self.control.record_landing_receipt(
            LandingReceiptRequest.from_mapping(
                {
                    "schema_version": 1,
                    "plan_id": issued["id"],
                    "request_sha256": issued["content_sha256"],
                    "nonce": issued["nonce"],
                    "outcome": "not_landed",
                    "observed_revision": "f" * 40,
                }
            ).to_dict(),
            recorded_by_handle="operator",
        )
        self.assertEqual(recorded["queue_item"]["state"], "refold_required")

        self.assertTrue(
            self.director().advance(
                enqueued["id"], expected_version=enqueued["version"]
            )
        )

        ruled = self.database.get_workflow_execution(enqueued["id"])
        self.assertEqual(
            [(ruling["kind"], ruling["state"]) for ruling in ruled["rulings"]],
            [("landing_refold_required", "open")],
        )
        self.assertTrue(
            self.director().advance(ruled["id"], expected_version=ruled["version"])
        )
        with self.assertRaisesRegex(ConflictError, "still requires a refold"):
            self.control.resolve_workflow_ruling(
                ruled["rulings"][0]["id"],
                expected_version=ruled["rulings"][0]["version"],
                decision="continue",
                resolved_by_handle="operator",
            )

    def test_landing_binding_and_transition_are_one_restart_safe_transaction(
        self,
    ) -> None:
        landing, _gate = self.drive_approved_to_landing(self.execution)
        with self.database.connect() as connection:
            connection.execute(
                "CREATE TRIGGER test_reject_landing_event "
                "BEFORE INSERT ON workflow_execution_events "
                "WHEN NEW.kind = 'workflow.landing_enqueued' BEGIN "
                "SELECT RAISE(ABORT, 'simulated event failure'); END"
            )
        with self.assertRaises(ConflictError):
            self.director().advance(landing["id"], expected_version=landing["version"])
        unchanged = self.database.get_workflow_execution(landing["id"])
        self.assertEqual(unchanged["version"], landing["version"])
        self.assertIsNone(unchanged["landing"])
        queued = self.control.list_integration_queue(project_key="workflow-project")
        self.assertEqual(len(queued), 1)

        with self.database.connect() as connection:
            connection.execute("DROP TRIGGER test_reject_landing_event")
        self.assertTrue(
            self.director().advance(landing["id"], expected_version=landing["version"])
        )
        recovered = self.database.get_workflow_execution(landing["id"])
        self.assertEqual(recovered["landing"]["queue_item_id"], queued[0]["id"])
        self.assertEqual(recovered["events"][-1]["kind"], "workflow.landing_enqueued")
        self.assertEqual(len(self.database.list_integration_queue()), 1)
        repeated = self.database.bind_workflow_landing(
            landing["id"],
            expected_version=landing["version"],
            correction_round=landing["correction_round"],
            candidate_id=recovered["landing"]["candidate_id"],
            policy_id=recovered["landing"]["initial_policy_id"],
            queue_item_id=recovered["landing"]["queue_item_id"],
        )
        self.assertEqual(
            repeated,
            {
                "execution_id": landing["id"],
                "correction_round": landing["correction_round"],
                "candidate_id": recovered["landing"]["candidate_id"],
                "policy_id": recovered["landing"]["initial_policy_id"],
                "queue_item_id": queued[0]["id"],
                "created_at": recovered["landing"]["created_at"],
            },
        )
        with self.assertRaises(ConcurrentUpdateError):
            self.database.bind_workflow_landing(
                landing["id"],
                expected_version=recovered["version"],
                correction_round=landing["correction_round"],
                candidate_id=recovered["landing"]["candidate_id"],
                policy_id=recovered["landing"]["initial_policy_id"],
                queue_item_id=recovered["landing"]["queue_item_id"],
            )

    def test_landing_binding_refuses_cancelled_queue_and_execution(self) -> None:
        landing, gate = self.drive_approved_to_landing(self.execution)
        queue = self.control.enqueue_integration(
            gate["policy_id"], created_by_handle="operator"
        )
        cancelled_queue = self.control.cancel_integration_item(
            queue["id"],
            expected_version=queue["version"],
            cancelled_by_handle="operator",
        )
        with self.assertRaisesRegex(ConflictError, "queue is cancelled"):
            self.database.bind_workflow_landing(
                landing["id"],
                expected_version=landing["version"],
                correction_round=landing["correction_round"],
                candidate_id=gate["candidate_id"],
                policy_id=gate["policy_id"],
                queue_item_id=cancelled_queue["id"],
            )
        self.assertIsNone(
            self.database.get_workflow_execution(landing["id"])["landing"]
        )

        other = self.start_execution(
            configuration_name="cancelled-before-binding",
            external_id="workflow-director-cancelled-before-binding",
            spec={
                "schema_version": 1,
                "review_separation": "different_profile_and_identity",
                "maintainer_approval": False,
                "validations": [],
                "max_correction_rounds": 2,
                "landing_mode": "manual",
            },
        )
        other_landing, other_gate = self.drive_approved_to_landing(other)
        other_queue = self.control.enqueue_integration(
            other_gate["policy_id"], created_by_handle="operator"
        )
        cancelled_execution = self.control.cancel_workflow_execution(
            other_landing["id"],
            expected_version=other_landing["version"],
            cancelled_by_handle="operator",
            reason="Exercise the inactive-execution fence.",
        )
        with self.assertRaisesRegex(ConflictError, "not ready for landing"):
            self.database.bind_workflow_landing(
                cancelled_execution["id"],
                expected_version=cancelled_execution["version"],
                correction_round=cancelled_execution["correction_round"],
                candidate_id=other_gate["candidate_id"],
                policy_id=other_gate["policy_id"],
                queue_item_id=other_queue["id"],
            )
        self.assertIsNone(
            self.database.get_workflow_execution(cancelled_execution["id"])["landing"]
        )

    def test_control_room_names_manual_landing_actions_without_nonce_content(
        self,
    ) -> None:
        landing, _gate = self.drive_approved_to_landing(self.execution)
        self.assertTrue(
            self.director().advance(landing["id"], expected_version=landing["version"])
        )
        enqueued = self.database.get_workflow_execution(landing["id"])
        snapshot = ControlRoom(self.database).snapshot()
        projected = next(
            item for item in snapshot["workflows"] if item["id"] == landing["id"]
        )
        self.assertEqual(projected["landing_mode"], "manual")
        self.assertEqual(
            projected["landing_queue_item_id"], enqueued["landing"]["queue_item_id"]
        )
        self.assertEqual(projected["landing_queue_state"], "queued")
        self.assertIsNone(projected["landing_plan_id"])
        self.assertIn(
            "workflow.manual_plan_required",
            {
                item["kind"]
                for item in snapshot["attention"]
                if item.get("workflow_execution_id") == landing["id"]
            },
        )

        issued = self.control.issue_workflow_manual_landing(
            enqueued["id"],
            expected_version=enqueued["version"],
            remote="origin",
            issued_by_handle="operator",
            result_store=self.results,
            candidate_store=self.candidates,
        )
        self.assertIn("nonce", issued)
        awaiting = ControlRoom(self.database).snapshot()
        projected = next(
            item for item in awaiting["workflows"] if item["id"] == landing["id"]
        )
        self.assertEqual(projected["landing_plan_id"], issued["id"])
        self.assertEqual(projected["landing_plan_state"], "pending")
        encoded = canonical_json(awaiting)
        self.assertNotIn(issued["nonce"], encoded)
        self.assertIn(
            "workflow.manual_receipt_pending",
            {
                item["kind"]
                for item in awaiting["attention"]
                if item.get("workflow_execution_id") == landing["id"]
            },
        )
        self.control.record_landing_receipt(
            LandingReceiptRequest.from_mapping(
                {
                    "schema_version": 1,
                    "plan_id": issued["id"],
                    "request_sha256": issued["content_sha256"],
                    "nonce": issued["nonce"],
                    "outcome": "not_landed",
                    "observed_revision": issued["plan"]["expected_base_revision"],
                }
            ).to_dict(),
            recorded_by_handle="operator",
        )
        retry = ControlRoom(self.database).snapshot()
        projected = next(
            item for item in retry["workflows"] if item["id"] == landing["id"]
        )
        self.assertEqual(projected["landing_queue_state"], "queued")
        self.assertEqual(projected["landing_plan_state"], "not_landed")
        self.assertIn(
            "workflow.manual_retry_required",
            {
                item["kind"]
                for item in retry["attention"]
                if item.get("workflow_execution_id") == landing["id"]
            },
        )

    def test_completion_rolls_back_outcome_and_seal_until_work_is_quiescent(
        self,
    ) -> None:
        landing, _gate = self.drive_approved_to_landing(self.execution)
        self.assertTrue(
            self.director().advance(landing["id"], expected_version=landing["version"])
        )
        enqueued = self.database.get_workflow_execution(landing["id"])
        issued = self.control.issue_workflow_manual_landing(
            enqueued["id"],
            expected_version=enqueued["version"],
            remote="origin",
            issued_by_handle="operator",
            result_store=self.results,
            candidate_store=self.candidates,
        )
        self.control.record_landing_receipt(
            LandingReceiptRequest.from_mapping(
                {
                    "schema_version": 1,
                    "plan_id": issued["id"],
                    "request_sha256": issued["content_sha256"],
                    "nonce": issued["nonce"],
                    "outcome": "landed",
                    "observed_revision": issued["plan"]["head_revision"],
                }
            ).to_dict(),
            recorded_by_handle="operator",
        )
        self.assertTrue(
            self.director().advance(
                enqueued["id"], expected_version=enqueued["version"]
            )
        )
        completion = self.database.get_workflow_execution(enqueued["id"])
        coordinator = self.database.create_run(
            project_key="workflow-project",
            profile_name="Producer",
            work_item_id=self.work_item["id"],
            requested_by=self.user["id"],
            source_revision=issued["plan"]["head_revision"],
        )
        with self.assertRaisesRegex(ConflictError, "active runs"):
            self.director().advance(
                completion["id"], expected_version=completion["version"]
            )
        unchanged = self.database.get_workflow_execution(completion["id"])
        self.assertEqual(
            (unchanged["state"], unchanged["stage"]), ("active", "completion")
        )
        self.assertIsNone(unchanged["completion"])
        memory = self.database.get_work_memory_for_run(coordinator["id"])
        self.assertEqual(memory["state"], "active")
        self.assertNotIn("outcome", {entry["kind"] for entry in memory["entries"]})

        preparing = self.database.begin_run_attempt(
            coordinator["id"],
            runtime_adapter="command",
            owner_id="closeout-assignment-author",
            expected_run_version=coordinator["version"],
        )
        attempt = self.database.start_run_attempt(
            preparing["id"],
            owner_id="closeout-assignment-author",
            expected_attempt_version=preparing["version"],
            expected_run_version=preparing["run_version"],
            source_revision=issued["plan"]["head_revision"],
            container_id="e" * 64,
            container_name="closeout-assignment-author",
            image_id="sha256:" + "f" * 64,
        )
        memory = self.database.get_work_memory_for_run(coordinator["id"])
        assignment = self.control.create_work_assignment(
            coordinator["id"],
            target_profile_name="Reviewer",
            spec=WorkAssignmentSpec.from_mapping(
                {
                    "schema_version": 1,
                    "title": "Hold closeout",
                    "objective": "Prove unfinished delegated work fences completion.",
                    "scope_paths": ["feature.txt"],
                    "acceptance_checks": ["Observe atomic rollback."],
                    "base_revision": issued["plan"]["head_revision"],
                }
            ),
            expected_thread_version=memory["version"],
            idempotency_key="hold-workflow-closeout",
        )
        workspace = self.root / "closeout-assignment-workspace"
        workspace.mkdir()
        (workspace / "feature.txt").write_text("approved\n", encoding="utf-8")
        self.results.stage(attempt["id"], workspace, issued["plan"]["head_revision"])
        captured = self.results.capture(attempt["id"], workspace)
        self.database.record_attempt_result(attempt["id"], captured.manifest)
        self.database.complete_run_attempt(
            attempt["id"],
            owner_id="closeout-assignment-author",
            expected_attempt_version=attempt["version"],
            exit_code=0,
            image_id=attempt["image_id"],
        )

        with self.assertRaisesRegex(ConflictError, "unfinished assignments"):
            self.director().advance(
                completion["id"], expected_version=completion["version"]
            )
        unchanged = self.database.get_workflow_execution(completion["id"])
        self.assertEqual(
            (unchanged["state"], unchanged["stage"]), ("active", "completion")
        )
        self.assertIsNone(unchanged["completion"])
        memory = self.database.get_work_memory_for_run(coordinator["id"])
        self.assertEqual(memory["state"], "active")
        self.assertEqual(memory["assignments"][0]["id"], assignment["id"])
        self.assertNotIn("outcome", {entry["kind"] for entry in memory["entries"]})

    def test_mixed_jira_intake_and_github_delivery_preserve_authority_boundaries(
        self,
    ) -> None:
        jira = jira_sidecar_spec(self.root / "jira-provider.sock")
        self.database.register_service_sidecar(
            name="jira-main", spec=jira, created_by=self.user["id"]
        )
        jira_binding = self.database.bind_project_capability(
            project_key="workflow-project",
            capability_name="work.get",
            capability_version=1,
            sidecar_name="jira-main",
            mapping_name="primary",
            bound_by=self.user["id"],
        )
        jira_api = FakeJiraAPI(
            [
                jira_api_response(
                    200,
                    jira_issue(
                        issue_id="jira-private-issue-10042",
                        title="Exercise the mixed-provider delivery path",
                    ),
                )
            ]
        )
        jira_operation = self.complete_bound_provider_operation(
            spec=self.provider_operation_spec(
                sidecar_name="jira-main",
                sidecar=jira,
                capability_name="work.get",
                capability_mode="read",
                idempotency_key="m14-mixed-jira-work-get",
                target={
                    "resource": {"kind": "work_project", "external_id": "ABC"},
                    "object_id": "ABC-42",
                    "object_format": None,
                    "expected_revision": None,
                    "desired_revision": None,
                },
                parameters={},
            ),
            binding_id=jira_binding["id"],
            owner_id="m14-jira-provider",
            invoke=JiraProvider(jira, jira_api).invoke,
        )
        imported = self.database.import_work_item_from_service_operation(
            project_key="workflow-project",
            operation_id=jira_operation["id"],
            imported_by=self.user["id"],
        )
        self.assertEqual(imported["import_status"], "created")
        self.assertEqual(imported["source"], "jira")
        self.assertEqual(
            imported["content"]["title"],
            "Exercise the mixed-provider delivery path",
        )
        self.assertEqual(len(imported["service_imports"]), 1)
        jira_provenance = imported["service_imports"][0]
        self.assertEqual(jira_provenance["service_operation_id"], jira_operation["id"])
        self.assertEqual(
            jira_provenance["service_operation_attempt_id"],
            jira_operation["attempts"][0]["id"],
        )
        self.assertEqual(jira_provenance["capability_binding_id"], jira_binding["id"])

        github_document = github_sidecar_spec(
            self.root / "github-provider.sock"
        ).to_dict()
        github_document["capabilities"].append(
            {"name": "refs.publish", "version": 1, "mode": "effect"}
        )
        github = ServiceSidecarSpec.from_mapping(github_document)
        self.database.register_service_sidecar(
            name="github-main", spec=github, created_by=self.user["id"]
        )
        github_bindings: dict[str, dict[str, object]] = {}
        for capability_name in (
            "refs.publish",
            "change.open",
            "checks.read",
            "landing.invoke",
        ):
            github_bindings[capability_name] = self.database.bind_project_capability(
                project_key="workflow-project",
                capability_name=capability_name,
                capability_version=1,
                sidecar_name="github-main",
                mapping_name="primary",
                bound_by=self.user["id"],
            )

        self.database.create_workflow_configuration(
            project_key="workflow-project",
            name="m14-mixed-provider",
            spec=WorkflowConfigurationSpec.from_mapping(
                {
                    "schema_version": 1,
                    "review_separation": "different_profile_and_identity",
                    "maintainer_approval": True,
                    "validations": [],
                    "max_correction_rounds": 2,
                    "landing_mode": "provider",
                }
            ),
            producer_profile_name="Producer",
            reviewer_profile_name="Reviewer",
            created_by=self.user["id"],
        )
        execution = self.database.start_workflow_execution(
            project_key="workflow-project",
            configuration_name="m14-mixed-provider",
            work_item_id=imported["id"],
            source_revision=self.base,
            expected_configuration_version=1,
            expected_context_version_id=self.project["context_version_id"],
            expected_work_item_version_id=imported["work_item_version_id"],
            expected_thread_generation=1,
            expected_thread_version=1,
            idempotency_key="m14-mixed-provider-workflow",
            requested_by=self.user["id"],
        )
        landing, gate = self.drive_approved_to_landing(execution)
        policy = self.database.get_gate_policy(gate["policy_id"])
        head_revision = policy["head_revision"]
        target_ref = "refs/heads/mgb/m14-" + gate["candidate_id"].removeprefix("cnd_")
        publication_spec = self.provider_operation_spec(
            sidecar_name="github-main",
            sidecar=github,
            capability_name="refs.publish",
            capability_mode="effect",
            idempotency_key="m14-mixed-github-publish",
            target={
                "repository": "acme/widgets",
                "resource_id": gate["candidate_id"],
                "object_format": "sha1",
                "expected_revision": None,
                "desired_revision": head_revision,
            },
            parameters={"target_ref": target_ref},
        )

        self.database.create_project(
            instance_id=self.instance["id"],
            krab_project_id="prj_" + "f" * 32,
            krab_project_key="foreign-publication",
            display_name="Foreign Publication",
            context=ProjectContext.from_mapping(
                {"purpose": "Prove candidate publication stays project-scoped"}
            ),
            created_by=self.user["id"],
        )
        foreign_binding = self.database.bind_project_capability(
            project_key="foreign-publication",
            capability_name="refs.publish",
            capability_version=1,
            sidecar_name="github-main",
            mapping_name="primary",
            bound_by=self.user["id"],
        )
        with self.assertRaisesRegex(ConflictError, "candidate.*project"):
            self.database.create_service_operation(
                spec=publication_spec,
                created_by=self.user["id"],
                project_capability_binding_id=foreign_binding["id"],
            )

        publisher = FakeGitPublisher()
        publication_api = FakeGitHubAPI(
            [
                github_api_response(404, {"message": "missing"}),
                github_api_response(
                    200,
                    github_ref(
                        head_revision,
                        target_ref.removeprefix("refs/heads/"),
                    ),
                ),
            ]
        )
        publication = self.complete_bound_provider_operation(
            spec=publication_spec,
            binding_id=github_bindings["refs.publish"]["id"],
            owner_id="m14-github-publisher",
            invoke=GitHubProvider(github, publication_api, publisher=publisher).invoke,
        )
        self.assertEqual(publication["state"], "succeeded")
        self.assertEqual(len(publisher.calls), 1)
        self.assertEqual(publisher.calls[0]["desired_revision"], head_revision)

        opened_pull = github_pull(
            base_sha=self.base,
            head_sha=head_revision,
            title="M14 mixed-provider candidate",
            body="Candidate produced and gated by Magic Glass Box.",
        )
        opened_pull.pop("merged")
        opened_pull["head"]["ref"] = target_ref.removeprefix("refs/heads/")
        change_api = FakeGitHubAPI(
            [
                github_api_response(200, []),
                github_api_response(200, github_ref(self.base)),
                github_api_response(
                    200,
                    github_ref(
                        head_revision,
                        target_ref.removeprefix("refs/heads/"),
                    ),
                ),
                github_api_response(201, opened_pull),
                github_api_response(200, opened_pull),
            ]
        )
        opened = self.complete_bound_provider_operation(
            spec=self.provider_operation_spec(
                sidecar_name="github-main",
                sidecar=github,
                capability_name="change.open",
                capability_mode="effect",
                idempotency_key="m14-mixed-github-open",
                target={
                    "repository": "acme/widgets",
                    "resource_id": target_ref,
                    "object_format": "sha1",
                    "expected_revision": self.base,
                    "desired_revision": head_revision,
                },
                parameters={
                    "base_ref": "refs/heads/main",
                    "body": "Candidate produced and gated by Magic Glass Box.",
                    "draft": False,
                    "head_ref": target_ref,
                    "title": "M14 mixed-provider candidate",
                },
            ),
            binding_id=github_bindings["change.open"]["id"],
            owner_id="m14-github-change",
            invoke=GitHubProvider(
                github, change_api, publisher=FakeGitPublisher()
            ).invoke,
        )
        self.assertEqual(opened["state"], "succeeded")
        self.assertEqual(
            opened["attempts"][0]["receipt"]["observed_revision"], head_revision
        )

        checks_api = FakeGitHubAPI(
            [
                github_api_response(
                    200,
                    github_pull(base_sha=self.base, head_sha=head_revision),
                ),
                github_api_response(
                    200,
                    {
                        "total_count": 1,
                        "check_runs": [
                            {
                                "name": "unit",
                                "status": "completed",
                                "conclusion": "success",
                            }
                        ],
                    },
                ),
                github_api_response(200, {"state": "success", "statuses": []}),
                github_api_response(
                    200,
                    [
                        {
                            "commit_id": head_revision,
                            "id": 1,
                            "state": "APPROVED",
                            "submitted_at": "2098-12-31T23:00:00Z",
                            "user": {"login": "reviewer"},
                        }
                    ],
                ),
            ]
        )
        checks = self.complete_bound_provider_operation(
            spec=self.provider_operation_spec(
                sidecar_name="github-main",
                sidecar=github,
                capability_name="checks.read",
                capability_mode="read",
                idempotency_key="m14-mixed-github-checks",
                target={
                    "repository": "acme/widgets",
                    "resource_id": "42",
                    "object_format": "sha1",
                    "expected_revision": self.base,
                    "desired_revision": head_revision,
                },
                parameters={
                    "required_approvals": 1,
                    "required_checks": ["unit"],
                },
            ),
            binding_id=github_bindings["checks.read"]["id"],
            owner_id="m14-github-checks",
            invoke=GitHubProvider(
                github, checks_api, publisher=FakeGitPublisher()
            ).invoke,
        )
        self.assertEqual(checks["state"], "succeeded")
        self.assertEqual(
            checks["attempts"][0]["receipt"]["observed_revision"], head_revision
        )

        self.assertTrue(
            self.director().advance(landing["id"], expected_version=landing["version"])
        )
        enqueued = self.database.get_workflow_execution(landing["id"])
        target = self.control.configure_workflow_provider_landing(
            enqueued["id"],
            expected_version=enqueued["version"],
            resource_id="42",
            merge_method="squash",
            configured_by_handle="operator",
        )
        self.assertFalse(
            self.director().advance(
                enqueued["id"], expected_version=enqueued["version"]
            )
        )
        claimed = self.database.get_workflow_execution(enqueued["id"])
        self.assertFalse(
            self.director().advance(claimed["id"], expected_version=claimed["version"])
        )
        issued_execution = self.database.get_workflow_execution(claimed["id"])
        issued = self.control.get_provider_landing(
            issued_execution["landing"]["provider_landing_id"]
        )
        landing_operation = issued["operation"]
        landing_dispatch = self.database.begin_service_operation_attempt(
            landing_operation["id"],
            phase="invoke",
            owner_id="m14-github-landing",
            expected_version=landing_operation["version"],
            lease_seconds=60,
        )
        landing_request = ServiceOperationRequest.from_mapping(
            landing_dispatch["request"]
        )
        observed_revision = "f" * 40
        landed_pull = github_pull(
            state="closed",
            merged=True,
            base_sha=observed_revision,
            head_sha=head_revision,
        )
        landed_pull["merge_commit_sha"] = observed_revision
        landing_api = FakeGitHubAPI(
            [
                github_api_response(
                    200,
                    github_pull(base_sha=self.base, head_sha=head_revision),
                ),
                github_api_response(200, github_ref(self.base)),
                github_api_response(
                    200,
                    {"sha": observed_revision, "merged": True, "message": "ok"},
                ),
                github_api_response(200, landed_pull),
                github_api_response(200, github_ref(observed_revision)),
                github_api_response(
                    200,
                    github_commit(
                        observed_revision,
                        self.database.get_gate_policy(gate["policy_id"])[
                            "tree_revision"
                        ],
                    ),
                ),
            ]
        )
        landing_response = GitHubProvider(
            github, landing_api, publisher=FakeGitPublisher()
        ).invoke(landing_request)
        settled_operation = self.database.complete_service_operation_attempt(
            landing_dispatch["attempt"]["id"],
            owner_id="m14-github-landing",
            expected_operation_version=landing_dispatch["operation"]["version"],
            response=landing_response,
        )
        self.assertEqual(settled_operation["state"], "succeeded")
        self.assertFalse(
            self.director().advance(
                issued_execution["id"], expected_version=issued_execution["version"]
            )
        )
        landed = self.database.get_workflow_execution(issued_execution["id"])
        self.assertTrue(
            self.director().advance(landed["id"], expected_version=landed["version"])
        )
        completion = self.database.get_workflow_execution(landed["id"])
        self.assertTrue(
            self.director().advance(
                completion["id"], expected_version=completion["version"]
            )
        )
        finished = self.database.get_workflow_execution(completion["id"])
        self.assertEqual(
            (finished["state"], finished["stage"]), ("completed", "completion")
        )
        self.assertEqual(finished["work_item_id"], imported["id"])
        self.assertEqual(
            finished["work_item_version_id"], imported["work_item_version_id"]
        )
        self.assertEqual(finished["completion"]["candidate_id"], gate["candidate_id"])
        self.assertEqual(finished["completion"]["observed_revision"], observed_revision)
        self.assertEqual(
            issued["provider_landing"]["capability_binding_id"],
            github_bindings["landing.invoke"]["id"],
        )
        self.assertEqual(
            issued["provider_landing"]["service_operation_id"],
            settled_operation["id"],
        )
        self.assertEqual(target["resource_id"], "42")

        producer = self.database.find_workflow_run(finished["id"], 0, "producer")
        reviewer = self.database.find_workflow_run(finished["id"], 0, "reviewer")
        self.assertIsNotNone(producer)
        self.assertIsNotNone(reviewer)
        assert producer is not None and reviewer is not None
        self.assertNotEqual(
            producer["profile_version_id"], reviewer["profile_version_id"]
        )
        self.assertNotEqual(
            self.database.get_run_transport(producer["id"])["agent_krab_identity_id"],
            self.database.get_run_transport(reviewer["id"])["agent_krab_identity_id"],
        )
        producer_execution = self.database.get_run_execution(producer["id"])
        reviewer_execution = self.database.get_run_execution(reviewer["id"])
        self.assertEqual(producer_execution["provider_authority_names"], [])
        self.assertEqual(reviewer_execution["provider_authority_names"], [])
        self.assertEqual(producer_execution["work_item"]["id"], imported["id"])
        self.assertEqual(reviewer_execution["work_item"]["id"], imported["id"])

        worker_and_workflow_projection = canonical_json(
            {
                "producer": producer_execution,
                "reviewer": reviewer_execution,
                "work_item": self.database.get_work_item(imported["id"]),
                "workflow_events": finished["events"],
            }
        )
        for private_value in (
            str(self.root / "jira-provider.sock"),
            str(self.root / "github-provider.sock"),
            "jira-account-123",
            "operator@example.test",
            "mgb-bot",
            "e" * 64,
            "Operator",
            "In Progress",
            "jira-private-issue-10042",
            "jql",
            "transitionId",
            "ghp_",
        ):
            self.assertNotIn(private_value, worker_and_workflow_projection)

        self.database.unbind_project_capability(
            github_bindings["landing.invoke"]["id"],
            expected_version=1,
            unbound_by=self.user["id"],
        )
        with self.assertRaisesRegex(ConflictError, "capability is unavailable"):
            self.database.resolve_project_capability(
                "workflow-project", "landing.invoke", 1
            )
        self.assertEqual(
            self.database.resolve_project_capability("workflow-project", "work.get", 1)[
                "id"
            ],
            jira_binding["id"],
        )

        self.database.unbind_project_capability(
            jira_binding["id"],
            expected_version=1,
            unbound_by=self.user["id"],
        )
        with self.assertRaisesRegex(ConflictError, "capability is unavailable"):
            self.database.resolve_project_capability("workflow-project", "work.get", 1)
        self.assertEqual(
            self.database.resolve_project_capability(
                "workflow-project", "checks.read", 1
            )["id"],
            github_bindings["checks.read"]["id"],
        )

    def test_provider_target_is_invoked_settled_and_closed_by_replacements(
        self,
    ) -> None:
        issued_execution, gate, issued = self.issue_provider_workflow_landing(
            configuration_name="provider-landing",
            external_id="workflow-director-provider-landing",
        )
        self.assertEqual(issued["operation"]["spec"]["target"]["resource_id"], "42")
        self.assertEqual(
            issued["operation"]["spec"]["target"]["desired_revision"],
            self.database.get_gate_policy(gate["policy_id"])["head_revision"],
        )

        self.complete_provider_operation(
            issued, outcome="succeeded", observed_revision="f" * 40
        )

        self.assertFalse(
            self.director().advance(
                issued_execution["id"], expected_version=issued_execution["version"]
            )
        )
        landed = self.database.get_workflow_execution(issued_execution["id"])
        self.assertEqual(landed["landing"]["queue_state"], "landed")
        self.assertEqual(landed["landing"]["receipt_kind"], "provider")
        self.assertEqual(landed["landing"]["receipt_observed_revision"], "f" * 40)
        self.assertTrue(
            self.director().advance(landed["id"], expected_version=landed["version"])
        )
        completion = self.database.get_workflow_execution(landed["id"])
        self.assertEqual(completion["stage"], "completion")
        self.assertTrue(
            self.director().advance(
                completion["id"], expected_version=completion["version"]
            )
        )
        finished = self.database.get_workflow_execution(completion["id"])
        self.assertEqual(finished["state"], "completed")
        self.assertEqual(finished["completion"]["observed_revision"], "f" * 40)

    def test_provider_failure_requires_explicit_ruling_for_each_retry(self) -> None:
        execution, _gate, issued = self.issue_provider_workflow_landing(
            configuration_name="provider-failure",
            external_id="workflow-director-provider-failure",
        )
        first_landing_id = issued["provider_landing"]["id"]
        self.complete_provider_operation(issued, outcome="denied")

        self.assertFalse(
            self.director().advance(
                execution["id"], expected_version=execution["version"]
            )
        )
        failed = self.database.get_workflow_execution(execution["id"])
        self.assertEqual(failed["landing"]["queue_state"], "queued")
        self.assertEqual(failed["landing"]["provider_landing_state"], "failed")
        self.assertTrue(
            self.director().advance(failed["id"], expected_version=failed["version"])
        )
        ruled = self.database.get_workflow_execution(failed["id"])
        ruling = ruled["rulings"][-1]
        self.assertEqual(ruling["kind"], "landing_failed")
        self.assertEqual(ruling["provider_landing_id"], first_landing_id)
        self.assertEqual(ruling["state"], "open")
        self.assertEqual(ruled["landing"]["provider_landing_id"], first_landing_id)

        resolved = self.control.resolve_workflow_ruling(
            ruling["id"],
            expected_version=ruling["version"],
            decision="continue",
            resolved_by_handle="operator",
        )
        self.assertEqual(resolved["decision"], "continue")
        retry = self.database.get_workflow_execution(ruled["id"])
        self.assertEqual((retry["stage"], retry["correction_round"]), ("landing", 0))
        self.assertFalse(
            self.director().advance(retry["id"], expected_version=retry["version"])
        )
        claimed = self.database.get_workflow_execution(retry["id"])
        with self.assertRaisesRegex(ValidationError, "supplied together"):
            self.control.issue_provider_landing(
                claimed["landing"]["queue_item_id"],
                owner_id=f"workflow-{claimed['id']}",
                expected_version=claimed["landing"]["queue_version"],
                resource_id="42",
                merge_method="squash",
                issued_by_handle="operator",
                workflow_execution_id=claimed["id"],
            )
        with self.assertRaisesRegex(ConflictError, "workflow target"):
            self.control.issue_provider_landing(
                claimed["landing"]["queue_item_id"],
                owner_id=f"workflow-{claimed['id']}",
                expected_version=claimed["landing"]["queue_version"],
                resource_id="43",
                merge_method="squash",
                issued_by_handle="operator",
                workflow_execution_id=claimed["id"],
                workflow_execution_version=claimed["version"],
            )
        with self.assertRaisesRegex(ConflictError, "workflow target"):
            self.control.issue_provider_landing(
                claimed["landing"]["queue_item_id"],
                owner_id=f"workflow-{claimed['id']}",
                expected_version=claimed["landing"]["queue_version"],
                resource_id="42",
                merge_method="merge",
                issued_by_handle="operator",
                workflow_execution_id=claimed["id"],
                workflow_execution_version=claimed["version"],
            )
        with self.assertRaises(ConcurrentUpdateError):
            self.control.issue_provider_landing(
                claimed["landing"]["queue_item_id"],
                owner_id=f"workflow-{claimed['id']}",
                expected_version=claimed["landing"]["queue_version"],
                resource_id="42",
                merge_method="squash",
                issued_by_handle="operator",
                workflow_execution_id=claimed["id"],
                workflow_execution_version=ruled["version"],
            )
        self.assertFalse(
            self.director().advance(claimed["id"], expected_version=claimed["version"])
        )
        reissued = self.database.get_workflow_execution(retry["id"])
        second_landing_id = reissued["landing"]["provider_landing_id"]
        self.assertNotEqual(second_landing_id, first_landing_id)

        second = self.control.get_provider_landing(second_landing_id)
        self.complete_provider_operation(second, outcome="denied")
        self.assertFalse(
            self.director().advance(
                reissued["id"], expected_version=reissued["version"]
            )
        )
        failed_again = self.database.get_workflow_execution(reissued["id"])
        self.assertTrue(
            self.director().advance(
                failed_again["id"], expected_version=failed_again["version"]
            )
        )
        reruled = self.database.get_workflow_execution(reissued["id"])
        self.assertEqual(len(reruled["rulings"]), 2)
        self.assertEqual(
            reruled["rulings"][-1]["provider_landing_id"], second_landing_id
        )
        self.assertEqual(reruled["rulings"][-1]["state"], "open")

    def test_activated_wall_time_does_not_block_a_landing_failure_ruling(self) -> None:
        enqueued, _gate, _activation, _bindings = self.activated_provider_landing(
            external_id="activated-landing-failure-after-wall-time"
        )
        self.assertFalse(
            self.director().advance(
                enqueued["id"], expected_version=enqueued["version"]
            )
        )
        claimed = self.database.get_workflow_execution(enqueued["id"])
        self.assertFalse(
            self.director().advance(claimed["id"], expected_version=claimed["version"])
        )
        awaiting = self.database.get_workflow_execution(enqueued["id"])
        issued = self.control.get_provider_landing(
            awaiting["landing"]["provider_landing_id"]
        )
        self.complete_provider_operation(issued, outcome="denied")
        self.assertFalse(
            self.director().advance(
                awaiting["id"], expected_version=awaiting["version"]
            )
        )
        failed = self.database.get_workflow_execution(awaiting["id"])
        self.assertTrue(
            self.director().advance(failed["id"], expected_version=failed["version"])
        )
        ruled = self.database.get_workflow_execution(failed["id"])
        ruling = ruled["rulings"][-1]
        self.assertEqual(ruling["kind"], "landing_failed")
        after_wall_time = (
            datetime.fromisoformat(ruled["created_at"]) + timedelta(seconds=10800)
        ).isoformat(timespec="microseconds")

        with mock.patch.object(self.database, "now", return_value=after_wall_time):
            resolved = self.control.resolve_workflow_ruling(
                ruling["id"],
                expected_version=ruling["version"],
                decision="continue",
                resolved_by_handle="operator",
            )

        self.assertEqual(resolved["decision"], "continue")
        self.assertEqual(
            self.database.get_workflow_execution(ruled["id"])["stage"], "landing"
        )

    def test_provider_landing_waits_without_consuming_retries_when_dependency_blocks(
        self,
    ) -> None:
        execution = self.start_execution(
            configuration_name="provider-dependency",
            external_id="workflow-director-provider-dependency",
            spec={
                "schema_version": 1,
                "review_separation": "different_profile_and_identity",
                "maintainer_approval": False,
                "validations": [],
                "max_correction_rounds": 2,
                "landing_mode": "provider",
            },
        )
        prerequisite = self.database.import_work_item(
            project_key="workflow-project",
            envelope=WorkItemEnvelope.from_mapping(
                {
                    "schema_version": 1,
                    "source": "manual",
                    "external_id": "workflow-prerequisite",
                    "source_updated_at": "2026-10-23T14:00:00Z",
                    "title": "Land the prerequisite first",
                    "brief": "This item deliberately remains unlanded.",
                }
            ),
            imported_by=self.user["id"],
        )
        dependency = self.control.add_landing_dependency(
            execution["work_item_id"],
            prerequisite["id"],
            created_by_handle="operator",
        )
        landing, _gate = self.drive_approved_to_landing(execution)
        self.assertTrue(
            self.director().advance(landing["id"], expected_version=landing["version"])
        )
        enqueued = self.database.get_workflow_execution(execution["id"])
        self.control.configure_workflow_provider_landing(
            enqueued["id"],
            expected_version=enqueued["version"],
            resource_id="42",
            merge_method="squash",
            configured_by_handle="operator",
        )

        self.assertFalse(
            self.director().advance(
                enqueued["id"], expected_version=enqueued["version"]
            )
        )
        waiting = self.database.get_workflow_execution(enqueued["id"])
        self.assertEqual(waiting["landing"]["blocked_dependency_count"], 1)
        self.assertEqual(waiting["landing"]["queue_state"], "queued")
        self.assertIsNone(waiting["landing"]["owner_id"])
        self.assertEqual(waiting["rulings"], [])

        self.control.remove_landing_dependency(
            dependency["id"],
            expected_version=dependency["version"],
            removed_by_handle="operator",
        )
        self.assertFalse(
            self.director().advance(waiting["id"], expected_version=waiting["version"])
        )
        unavailable = self.database.get_workflow_execution(waiting["id"])
        self.assertEqual(unavailable["landing"]["blocked_dependency_count"], 0)
        self.assertFalse(unavailable["landing"]["provider_available"])
        self.assertEqual(unavailable["landing"]["queue_state"], "queued")
        snapshot = ControlRoom(self.database).snapshot()
        self.assertIn(
            "workflow.provider_capability_required",
            {
                item["kind"]
                for item in snapshot["attention"]
                if item.get("workflow_execution_id") == waiting["id"]
            },
        )

    def test_landing_mode_never_falls_back_to_an_incompatible_authority(self) -> None:
        provider = self.start_execution(
            configuration_name="provider-no-fallback",
            external_id="workflow-director-provider-no-fallback",
            spec={
                "schema_version": 1,
                "review_separation": "different_profile_and_identity",
                "maintainer_approval": False,
                "validations": [],
                "max_correction_rounds": 2,
                "landing_mode": "provider",
            },
        )
        landing, _gate = self.drive_approved_to_landing(provider)
        self.assertTrue(
            self.director().advance(landing["id"], expected_version=landing["version"])
        )
        enqueued = self.database.get_workflow_execution(provider["id"])
        with self.assertRaisesRegex(ConflictError, "provider landing"):
            self.control.issue_workflow_manual_landing(
                enqueued["id"],
                expected_version=enqueued["version"],
                remote="origin",
                issued_by_handle="operator",
                result_store=self.results,
                candidate_store=self.candidates,
            )
        queue = self.control.claim_integration_item(
            enqueued["landing"]["queue_item_id"],
            owner_id="generic-operator",
            expected_version=enqueued["landing"]["queue_version"],
            lease_seconds=60,
        )
        with self.assertRaisesRegex(ValidationError, "supplied together"):
            self.control.issue_landing_plan(
                queue["id"],
                owner_id="generic-operator",
                expected_version=queue["version"],
                remote="origin",
                issued_by_handle="operator",
                result_store=self.results,
                candidate_store=self.candidates,
                workflow_execution_id=enqueued["id"],
            )
        with self.assertRaisesRegex(ConflictError, "provider landing"):
            self.control.issue_landing_plan(
                queue["id"],
                owner_id="generic-operator",
                expected_version=queue["version"],
                remote="origin",
                issued_by_handle="operator",
                result_store=self.results,
                candidate_store=self.candidates,
                workflow_execution_id=enqueued["id"],
                workflow_execution_version=enqueued["version"],
            )
        with self.assertRaisesRegex(
            ConflictError, "workflow landing authority is required"
        ):
            self.control.issue_landing_plan(
                queue["id"],
                owner_id="generic-operator",
                expected_version=queue["version"],
                remote="origin",
                issued_by_handle="operator",
                result_store=self.results,
                candidate_store=self.candidates,
            )
        self.control.release_integration_claim(
            queue["id"],
            owner_id="generic-operator",
            expected_version=queue["version"],
        )

        manual_landing, _gate = self.drive_approved_to_landing(self.execution)
        self.assertTrue(
            self.director().advance(
                manual_landing["id"], expected_version=manual_landing["version"]
            )
        )
        manual = self.database.get_workflow_execution(self.execution["id"])
        with self.assertRaisesRegex(ConflictError, "manual landing"):
            self.control.configure_workflow_provider_landing(
                manual["id"],
                expected_version=manual["version"],
                resource_id="42",
                merge_method="squash",
                configured_by_handle="operator",
            )
        with self.assertRaises(ConcurrentUpdateError):
            self.control.issue_workflow_manual_landing(
                manual["id"],
                expected_version=manual["version"] + 1,
                remote="origin",
                issued_by_handle="operator",
                result_store=self.results,
                candidate_store=self.candidates,
            )

        manual_queue = self.database.get_integration_queue_item(
            manual["landing"]["queue_item_id"]
        )
        if manual_queue["state"] == "queued":
            manual_queue = self.control.claim_integration_item(
                manual_queue["id"],
                owner_id="generic-provider",
                expected_version=manual_queue["version"],
                lease_seconds=60,
            )
        with self.assertRaisesRegex(
            ConflictError, "workflow landing authority is required"
        ):
            self.control.issue_provider_landing(
                manual_queue["id"],
                owner_id=manual_queue["owner_id"],
                expected_version=manual_queue["version"],
                resource_id="42",
                merge_method="squash",
                issued_by_handle="operator",
            )

    def test_manual_landing_issuance_rejects_cancelled_workflow_at_landing_stage(
        self,
    ) -> None:
        manual_landing, _gate = self.drive_approved_to_landing(self.execution)
        self.assertTrue(
            self.director().advance(
                manual_landing["id"], expected_version=manual_landing["version"]
            )
        )
        manual = self.database.get_workflow_execution(self.execution["id"])
        self.control.issue_workflow_manual_landing(
            manual["id"],
            expected_version=manual["version"],
            remote="origin",
            issued_by_handle="operator",
            result_store=self.results,
            candidate_store=self.candidates,
        )
        cancelled_manual = self.control.cancel_workflow_execution(
            manual["id"],
            expected_version=manual["version"],
            cancelled_by_handle="operator",
            reason="Exercise the landing issuance fence.",
        )
        manual_queue = self.database.get_integration_queue_item(
            cancelled_manual["landing"]["queue_item_id"]
        )
        with self.assertRaisesRegex(ConflictError, "workflow is not awaiting landing"):
            self.control.issue_landing_plan(
                manual_queue["id"],
                owner_id=f"workflow-{cancelled_manual['id']}",
                expected_version=manual_queue["version"],
                remote="origin",
                issued_by_handle="operator",
                result_store=self.results,
                candidate_store=self.candidates,
                workflow_execution_id=cancelled_manual["id"],
                workflow_execution_version=cancelled_manual["version"],
            )

        oversized_execution_id = "x" * 65
        with self.assertRaises(ValidationError):
            self.database.issue_landing_plan(
                "queue",
                owner_id="owner",
                expected_version=1,
                candidate_repository=self.repository,
                remote="origin",
                issued_by=self.user["id"],
                workflow_execution_id=oversized_execution_id,
                workflow_execution_version=1,
            )

    def test_provider_landing_issuance_rejects_cancelled_workflow_at_landing_stage(
        self,
    ) -> None:
        provider, _provider_gate, _issued = self.issue_provider_workflow_landing(
            configuration_name="provider-cancelled-issuance",
            external_id="workflow-director-provider-cancelled-issuance",
        )
        cancelled_provider = self.control.cancel_workflow_execution(
            provider["id"],
            expected_version=provider["version"],
            cancelled_by_handle="operator",
            reason="Exercise the provider issuance fence.",
        )
        provider_queue = self.database.get_integration_queue_item(
            cancelled_provider["landing"]["queue_item_id"]
        )
        with self.assertRaisesRegex(ConflictError, "workflow is not awaiting landing"):
            self.control.issue_provider_landing(
                provider_queue["id"],
                owner_id=f"workflow-{cancelled_provider['id']}",
                expected_version=provider_queue["version"],
                resource_id="42",
                merge_method="squash",
                issued_by_handle="operator",
                workflow_execution_id=cancelled_provider["id"],
                workflow_execution_version=cancelled_provider["version"],
            )
        oversized_execution_id = "x" * 65
        with self.assertRaises(ValidationError):
            self.database.issue_provider_landing(
                "queue",
                owner_id="owner",
                expected_version=1,
                resource_id="42",
                parameters={},
                issued_by=self.user["id"],
                workflow_execution_id=oversized_execution_id,
                workflow_execution_version=1,
            )

    def test_activated_workflow_cancellation_requires_activation_owner(self) -> None:
        coordinator = self.database.create_user(
            "cancellation-coordinator", "Cancellation Coordinator"
        )
        execution, _activation, _bindings = self.start_activated_provider_execution(
            external_id="activated-cancellation-authority",
            requested_by=coordinator["id"],
        )

        with self.assertRaisesRegex(ConflictError, "activation owner"):
            self.control.cancel_workflow_execution(
                execution["id"],
                expected_version=execution["version"],
                cancelled_by_handle=coordinator["handle"],
                reason="The requester cannot supersede the pinned owner.",
            )

        unchanged = self.database.get_workflow_execution(execution["id"])
        self.assertEqual(unchanged["state"], "active")
        self.assertEqual(unchanged["version"], execution["version"])

        cancelled = self.control.cancel_workflow_execution(
            execution["id"],
            expected_version=execution["version"],
            cancelled_by_handle="operator",
            reason="The pinned activation owner stopped the workflow.",
        )
        self.assertEqual(cancelled["state"], "cancelled")
        self.assertEqual(cancelled["events"][-1]["actor"], "operator")

    def test_provider_landing_retry_rechecks_latest_maintainer_gate(self) -> None:
        awaiting, gate, issued = self.issue_activated_provider_landing(
            external_id="landing-gate-revalidation"
        )
        operation = issued["operation"]
        first_attempt = self.database.begin_service_operation_attempt(
            operation["id"],
            phase="invoke",
            owner_id="first-landing-supervisor",
            expected_version=operation["version"],
            lease_seconds=60,
        )
        retryable = self.database.fail_service_operation_attempt(
            first_attempt["attempt"]["id"],
            owner_id="first-landing-supervisor",
            expected_operation_version=first_attempt["operation"]["version"],
            outcome="unavailable",
            error_code="provider_unavailable",
        )
        self.assertEqual(retryable["state"], "retryable")
        with self.database.connect() as connection, connection:
            connection.execute(
                "UPDATE service_operations SET eligible_at = ? WHERE id = ?",
                ("2000-01-01T00:00:00.000000+00:00", operation["id"]),
            )
        policy = self.database.get_gate_policy(gate["policy_id"])
        self.control.record_maintainer_review(
            gate["policy_id"],
            review_request={
                "schema_version": 1,
                "decision": "changes_requested",
                "summary": "Do not land the candidate yet.",
                "details": ["The latest maintainer disposition withdrew approval."],
            },
            recorded_by_handle="operator",
            expected_policy_revision=policy["policy_revision"],
        )
        self.assertFalse(self.database.gate_readiness(gate["policy_id"])["ready"])

        with self.assertRaisesRegex(ConflictError, "gates are not ready"):
            self.database.begin_service_operation_attempt(
                operation["id"],
                phase="invoke",
                owner_id="stale-landing-supervisor",
                expected_version=retryable["version"],
                lease_seconds=60,
            )

        unchanged = self.database.get_service_operation(operation["id"])
        self.assertEqual(unchanged["state"], "retryable")
        self.assertEqual(unchanged["version"], retryable["version"])
        self.assertEqual(len(unchanged["attempts"]), 1)

    def test_provider_landing_invoke_rechecks_open_target_hold(self) -> None:
        awaiting, _gate, issued = self.issue_activated_provider_landing(
            external_id="landing-hold-revalidation"
        )
        self.control.place_integration_target_hold(
            awaiting["id"],
            expected_execution_version=awaiting["version"],
            reason_summary="A post-approval regression blocks provider dispatch.",
            placed_by_handle="operator",
            idempotency_key="pre-dispatch-target-hold",
        )

        operation = issued["operation"]
        with self.assertRaisesRegex(ConflictError, "target is held"):
            self.database.begin_service_operation_attempt(
                operation["id"],
                phase="invoke",
                owner_id="held-landing-supervisor",
                expected_version=operation["version"],
                lease_seconds=60,
            )

        unchanged = self.database.get_service_operation(operation["id"])
        self.assertEqual(unchanged["state"], "pending")
        self.assertEqual(unchanged["attempts"], [])

    def test_provider_landing_invoke_rechecks_workflow_cancellation(self) -> None:
        awaiting, _gate, issued = self.issue_activated_provider_landing(
            external_id="landing-cancellation-revalidation"
        )
        self.control.cancel_workflow_execution(
            awaiting["id"],
            expected_version=awaiting["version"],
            cancelled_by_handle="operator",
            reason="Cancel before the provider effect begins.",
        )

        operation = issued["operation"]
        with self.assertRaisesRegex(ConflictError, "workflow authority is stale"):
            self.database.begin_service_operation_attempt(
                operation["id"],
                phase="invoke",
                owner_id="cancelled-landing-supervisor",
                expected_version=operation["version"],
                lease_seconds=60,
            )

        unchanged = self.database.get_service_operation(operation["id"])
        self.assertEqual(unchanged["state"], "pending")
        self.assertEqual(unchanged["attempts"], [])

    def test_provider_landing_invoke_rejects_stale_queue_authority(self) -> None:
        awaiting, _gate, issued = self.issue_activated_provider_landing(
            external_id="landing-queue-revalidation"
        )
        with self.database.connect() as connection, connection:
            connection.execute(
                "UPDATE integration_queue_items SET state = 'queued' WHERE id = ?",
                (awaiting["landing"]["queue_item_id"],),
            )

        operation = issued["operation"]
        with self.assertRaisesRegex(ConflictError, "authority is stale"):
            self.database.begin_service_operation_attempt(
                operation["id"],
                phase="invoke",
                owner_id="stale-queue-supervisor",
                expected_version=operation["version"],
                lease_seconds=60,
            )

        unchanged = self.database.get_service_operation(operation["id"])
        self.assertEqual(unchanged["state"], "pending")
        self.assertEqual(unchanged["attempts"], [])

    def test_provider_landing_reconcile_survives_later_target_hold(self) -> None:
        awaiting, _gate, issued = self.issue_activated_provider_landing(
            external_id="landing-reconcile-after-hold"
        )
        operation = issued["operation"]
        dispatch = self.database.begin_service_operation_attempt(
            operation["id"],
            phase="invoke",
            owner_id="lost-landing-supervisor",
            expected_version=operation["version"],
            lease_seconds=60,
        )
        self.database.fail_service_operation_attempt(
            dispatch["attempt"]["id"],
            owner_id="lost-landing-supervisor",
            expected_operation_version=dispatch["operation"]["version"],
            outcome="ambiguous",
            error_code="receipt_lost",
        )
        uncertain = self.database.get_service_operation(operation["id"])
        self.assertEqual(uncertain["state"], "uncertain")
        self.control.place_integration_target_hold(
            awaiting["id"],
            expected_execution_version=awaiting["version"],
            reason_summary="Reconcile truth but do not issue a fresh merge.",
            placed_by_handle="operator",
            idempotency_key="post-dispatch-target-hold",
        )

        reconciliation = self.database.begin_service_operation_attempt(
            operation["id"],
            phase="reconcile",
            owner_id="replacement-landing-supervisor",
            expected_version=uncertain["version"],
            lease_seconds=60,
        )
        self.assertEqual(reconciliation["attempt"]["phase"], "reconcile")
        self.assertEqual(reconciliation["operation"]["state"], "dispatching")

    def test_restart_safe_change_round_reaches_exact_maintainer_handoff(self) -> None:
        # A later profile revision must not rewrite the workflow's pinned producer.
        self.database.add_agent_profile_version(
            name="Producer",
            spec=AgentProfileSpec.create(
                image="producer@sha256:new",
                command=["producer", "run"],
                network_mode="none",
                workspace_mode="copy_on_write",
            ),
            krab_identity_id=self.database.get_agent_profile("Producer")[
                "krab_identity_id"
            ],
            created_by=self.user["id"],
        )

        review_one, gate_one, reviewer_one = self.drive_build_to_review(
            self.execution, before="base\n", after="first\n"
        )
        producer_one = self.database.find_workflow_run(
            self.execution["id"], 0, "producer"
        )
        self.assertEqual(
            producer_one["profile_version_id"],
            self.configuration["roles"]["producer"]["profile_version_id"],
        )
        self.finish_run(
            reviewer_one,
            source_revision=self.database.get_gate_policy(gate_one["policy_id"])[
                "head_revision"
            ],
            before="first\n",
            after="first\n",
            review_outcome="changes_requested",
        )
        self.assertTrue(
            self.director().advance(
                review_one["id"], expected_version=review_one["version"]
            )
        )
        correction = self.database.get_workflow_execution(review_one["id"])
        self.assertEqual(
            (correction["stage"], correction["correction_round"]), ("build", 1)
        )
        verdict_one = self.database.get_typed_review_verdict(
            gate_one["policy_id"], reviewer_one["id"]
        )
        evidence_one = next(
            item
            for item in self.database.list_gate_evidence(gate_one["policy_id"])
            if item["gate_name"] == "independent-review"
        )
        round_cause = {
            "schema_version": 1,
            "kind": "reviewer_finding",
            "finding_classes": ["review_finding"],
            "policy_id": gate_one["policy_id"],
            "reviewer_run_id": reviewer_one["id"],
            "reviewer_attempt_id": verdict_one["reviewer_attempt_id"],
            "review_evidence_id": evidence_one["id"],
            "review_entry_id": verdict_one["work_log_entry_id"],
            "scope_review_id": None,
            "maintainer_review_id": None,
            "gate_name": None,
        }
        self.assert_transition_event(
            correction["events"][-1],
            kind="workflow.correction_started",
            from_stage="review",
            to_stage="build",
            from_round=0,
            to_round=1,
            metadata={
                "policy_id": gate_one["policy_id"],
                "feedback_source": "independent_review",
                "review_evidence_id": evidence_one["id"],
                "review_entry_id": verdict_one["work_log_entry_id"],
                "round_cause": round_cause,
            },
        )

        review_two, gate_two, reviewer_two = self.drive_build_to_review(
            correction, before="first\n", after="second\n"
        )
        first_candidate = self.database.get_candidate(gate_one["candidate_id"])
        second_candidate = self.database.get_candidate(gate_two["candidate_id"])
        self.assertEqual(
            second_candidate["base_revision"], first_candidate["head_revision"]
        )
        self.assertNotEqual(gate_two["policy_id"], gate_one["policy_id"])
        self.finish_run(
            reviewer_two,
            source_revision=self.database.get_gate_policy(gate_two["policy_id"])[
                "head_revision"
            ],
            before="second\n",
            after="second\n",
            review_outcome="approved",
        )
        self.assertTrue(
            self.director().advance(
                review_two["id"], expected_version=review_two["version"]
            )
        )
        maintainer = self.database.get_workflow_execution(review_two["id"])
        self.assertEqual(maintainer["stage"], "maintainer")
        evidence_two = next(
            item
            for item in self.database.list_gate_evidence(gate_two["policy_id"])
            if item["gate_name"] == "independent-review"
        )
        policy_two = self.database.get_gate_policy(gate_two["policy_id"])
        self.assert_transition_event(
            maintainer["events"][-1],
            kind="workflow.maintainer_pending",
            from_stage="review",
            to_stage="maintainer",
            from_round=1,
            to_round=1,
            metadata={
                "candidate_id": gate_two["candidate_id"],
                "policy_id": gate_two["policy_id"],
                "review_evidence_id": evidence_two["id"],
                "head_revision": policy_two["head_revision"],
            },
        )
        self.assertFalse(
            self.director().advance(
                maintainer["id"], expected_version=maintainer["version"]
            )
        )

        disposition = self.control.record_maintainer_review(
            gate_two["policy_id"],
            review_request={
                "schema_version": 1,
                "decision": "approved",
                "summary": "Product fit approved for landing.",
                "details": [],
            },
            recorded_by_handle="operator",
            expected_policy_revision=policy_two["policy_revision"],
        )
        self.assertTrue(
            self.director().advance(
                maintainer["id"], expected_version=maintainer["version"]
            )
        )
        ready = self.database.get_workflow_execution(maintainer["id"])
        self.assertEqual((ready["stage"], ready["correction_round"]), ("landing", 1))
        self.assert_transition_event(
            ready["events"][-1],
            kind="workflow.landing_ready",
            from_stage="maintainer",
            to_stage="landing",
            from_round=1,
            to_round=1,
            metadata={
                "candidate_id": gate_two["candidate_id"],
                "policy_id": gate_two["policy_id"],
                "maintainer_review_id": disposition["id"],
                "head_revision": policy_two["head_revision"],
            },
        )
        self.assertTrue(
            self.director().advance(ready["id"], expected_version=maintainer["version"])
        )
        self.assertTrue(
            self.director().advance(ready["id"], expected_version=ready["version"])
        )
        enqueued = self.database.get_workflow_execution(ready["id"])
        queue = self.database.get_integration_queue_item(
            enqueued["landing"]["queue_item_id"]
        )
        self.assertEqual(queue["state"], "refold_required")
        self.assertEqual(queue["current_revision"], self.base)

        # A genuine external advance is not a correction chain. It must remain
        # on the ordinary refold path instead of inheriting the workflow's gates.
        drifted = "f" * 40
        with self.database.connect() as connection:
            connection.execute(
                "UPDATE integration_refs SET current_revision = ? WHERE id = ?",
                (drifted, queue["integration_ref_id"]),
            )
        self.assertIsNone(
            self.database.accept_workflow_landing_chain(
                enqueued["id"],
                expected_queue_version=queue["version"],
                accepted_by=self.user["id"],
            )
        )
        self.assertEqual(
            self.database.get_integration_queue_item(queue["id"])["state"],
            "refold_required",
        )
        with self.database.connect() as connection:
            connection.execute(
                "UPDATE integration_refs SET current_revision = ? WHERE id = ?",
                (self.base, queue["integration_ref_id"]),
            )

        self.assertFalse(
            self.director().advance(
                enqueued["id"], expected_version=enqueued["version"]
            )
        )
        accepted = self.database.get_workflow_execution(enqueued["id"])
        accepted_queue = self.database.get_integration_queue_item(queue["id"])
        self.assertEqual(accepted_queue["state"], "queued")
        self.assertEqual(
            accepted_queue["events"][-1]["kind"],
            "queue.workflow_chain_accepted",
        )
        self.assertEqual(
            accepted_queue["events"][0]["metadata"],
            {"policy_id": gate_two["policy_id"]},
        )
        chain = self.database.get_workflow_landing_chain(enqueued["id"])
        self.assertEqual(chain["root_revision"], self.base)
        self.assertEqual(chain["head_revision"], policy_two["head_revision"])
        self.assertEqual(
            set(chain["chain"]),
            {
                "schema_version",
                "execution_id",
                "queue_item_id",
                "correction_round",
                "candidate_id",
                "policy_id",
                "project_id",
                "context_version_id",
                "work_thread_id",
                "integration_ref",
                "root_revision",
                "head_revision",
                "object_format",
                "rounds",
            },
        )
        for round_record in chain["chain"]["rounds"]:
            self.assertEqual(
                set(round_record),
                {
                    "correction_round",
                    "candidate_id",
                    "policy_id",
                    "policy_revision",
                    "base_revision",
                    "head_revision",
                    "tree_revision",
                },
            )
        self.assertEqual(
            [item["policy_id"] for item in chain["chain"]["rounds"]],
            [gate_one["policy_id"], gate_two["policy_id"]],
        )

        issued = self.control.issue_workflow_manual_landing(
            accepted["id"],
            expected_version=accepted["version"],
            remote="origin",
            issued_by_handle="operator",
            result_store=self.results,
            candidate_store=self.candidates,
        )
        self.assertEqual(issued["plan"]["expected_base_revision"], self.base)
        self.assertEqual(issued["plan"]["head_revision"], policy_two["head_revision"])
        self.assertEqual(self.database.status()["counts"]["workflow_run_bindings"], 4)

    def test_provider_landing_uses_one_approved_correction_chain(self) -> None:
        execution = self.start_execution(
            configuration_name="provider-correction-chain",
            external_id="workflow-director-provider-correction-chain",
            spec={
                "schema_version": 1,
                "review_separation": "different_profile_and_identity",
                "maintainer_approval": False,
                "validations": [],
                "max_correction_rounds": 2,
                "landing_mode": "provider",
            },
        )
        review_one, gate_one, reviewer_one = self.drive_build_to_review(
            execution, before="base\n", after="first\n"
        )
        first_policy = self.database.get_gate_policy(gate_one["policy_id"])
        self.finish_run(
            reviewer_one,
            source_revision=first_policy["head_revision"],
            before="first\n",
            after="first\n",
            review_outcome="changes_requested",
        )
        self.assertTrue(
            self.director().advance(
                review_one["id"], expected_version=review_one["version"]
            )
        )
        correction = self.database.get_workflow_execution(execution["id"])

        review_two, gate_two, reviewer_two = self.drive_build_to_review(
            correction, before="first\n", after="second\n"
        )
        final_policy = self.database.get_gate_policy(gate_two["policy_id"])
        self.finish_run(
            reviewer_two,
            source_revision=final_policy["head_revision"],
            before="second\n",
            after="second\n",
            review_outcome="approved",
        )
        self.assertTrue(
            self.director().advance(
                review_two["id"], expected_version=review_two["version"]
            )
        )
        ready = self.database.get_workflow_execution(execution["id"])
        self.assertEqual((ready["stage"], ready["correction_round"]), ("landing", 1))

        self.assertTrue(
            self.director().advance(ready["id"], expected_version=ready["version"])
        )
        enqueued = self.database.get_workflow_execution(execution["id"])
        self.assertEqual(enqueued["landing"]["queue_state"], "refold_required")
        self.assertFalse(
            self.director().advance(
                enqueued["id"], expected_version=enqueued["version"]
            )
        )
        accepted = self.database.get_workflow_execution(execution["id"])
        self.assertEqual(accepted["landing"]["queue_state"], "queued")
        chain = self.database.get_workflow_landing_chain(execution["id"])
        replayed = self.database.accept_workflow_landing_chain(
            execution["id"],
            expected_queue_version=accepted["landing"]["queue_version"],
            accepted_by=self.user["id"],
        )
        self.assertEqual(replayed, chain)

        self.register_provider_landing_sidecar()
        self.control.configure_workflow_provider_landing(
            accepted["id"],
            expected_version=accepted["version"],
            resource_id="42",
            merge_method="squash",
            configured_by_handle="operator",
        )
        self.assertFalse(
            self.director().advance(
                accepted["id"], expected_version=accepted["version"]
            )
        )
        claimed = self.database.get_workflow_execution(execution["id"])
        self.assertEqual(claimed["landing"]["queue_state"], "claimed")
        self.assertFalse(
            self.director().advance(claimed["id"], expected_version=claimed["version"])
        )
        issued_execution = self.database.get_workflow_execution(execution["id"])
        issued = self.control.get_provider_landing(
            issued_execution["landing"]["provider_landing_id"]
        )
        self.assertEqual(
            issued["operation"]["spec"]["target"]["expected_revision"], self.base
        )
        self.assertEqual(
            issued["operation"]["spec"]["target"]["desired_revision"],
            final_policy["head_revision"],
        )
        self.assertEqual(
            issued["provider_landing"]["request"]["expected_base_revision"],
            self.base,
        )
        self.assertEqual(
            issued["provider_landing"]["evidence_snapshot"][
                "workflow_landing_chain_sha256"
            ],
            chain["content_sha256"],
        )

    def test_cancelled_execution_is_a_noop_at_its_current_version(self) -> None:
        cancelled = self.control.cancel_workflow_execution(
            self.execution["id"],
            expected_version=self.execution["version"],
            cancelled_by_handle="operator",
            reason="Do not start this prescription.",
        )

        self.assertTrue(
            self.director().advance(
                cancelled["id"], expected_version=cancelled["version"]
            )
        )
        self.assertIsNone(
            self.database.find_workflow_run(cancelled["id"], 0, "producer")
        )

    def test_gate_binding_is_idempotent_and_producer_scoped(self) -> None:
        director = self.director()
        self.assertFalse(
            director.advance(
                self.execution["id"], expected_version=self.execution["version"]
            )
        )
        producer = self.database.find_workflow_run(self.execution["id"], 0, "producer")
        self.assertIsNotNone(producer)
        self.finish_run(
            producer,
            source_revision=producer["source_revision"],
            before="base\n",
            after="candidate\n",
        )
        self.assertFalse(
            director.advance(
                self.execution["id"], expected_version=self.execution["version"]
            )
        )
        candidates = self.database.list_candidates(
            producer_run_id=producer["id"], limit=2
        )
        self.assertEqual(len(candidates), 1)
        candidate = candidates[0]
        policy = self.control.create_gate_policy(
            candidate["id"],
            {
                "schema_version": 1,
                "review_separation": "different_profile_and_identity",
                "validations": [],
                "maintainer_approval": True,
            },
            created_by_handle="operator",
            image_resolver=lambda image: self.fail(
                f"empty validation policy unexpectedly resolved {image}"
            ),
        )

        binding = self.database.bind_workflow_gate(
            self.execution["id"],
            correction_round=0,
            candidate_id=candidate["id"],
            policy_id=policy["id"],
        )
        self.assertEqual(
            binding, self.database.get_workflow_gate(self.execution["id"], 0)
        )
        self.assertEqual(
            self.database.bind_workflow_gate(
                self.execution["id"],
                correction_round=0,
                candidate_id=candidate["id"],
                policy_id=policy["id"],
            ),
            binding,
        )
        with self.assertRaisesRegex(ConflictError, "another gate policy"):
            self.database.bind_workflow_gate(
                self.execution["id"],
                correction_round=0,
                candidate_id="can_" + "f" * 32,
                policy_id=policy["id"],
            )

        foreign = self.start_execution(
            configuration_name="foreign-gate",
            external_id="workflow-director-foreign-gate",
            spec={
                "schema_version": 1,
                "review_separation": "different_profile_and_identity",
                "maintainer_approval": True,
                "validations": [],
                "max_correction_rounds": 2,
                "landing_mode": "manual",
            },
        )
        with self.assertRaisesRegex(ConflictError, "not produced by this round"):
            self.database.bind_workflow_gate(
                foreign["id"],
                correction_round=0,
                candidate_id=candidate["id"],
                policy_id=policy["id"],
            )

    def test_transition_guards_round_bounds_and_metadata_budget(self) -> None:
        transition = {
            "expected_version": self.execution["version"],
            "expected_correction_round": 0,
            "target_stage": "review",
            "target_correction_round": 0,
            "event_kind": "workflow.review_started",
            "metadata": {},
        }
        with self.assertRaises(ValidationError):
            self.database.advance_workflow_execution(
                self.execution["id"], expected_stage="invalid", **transition
            )
        with self.assertRaises(ValidationError):
            self.database.advance_workflow_execution(
                self.execution["id"],
                **{
                    **transition,
                    "expected_stage": "build",
                    "target_stage": "invalid",
                },
            )
        with self.assertRaises(ConcurrentUpdateError):
            self.database.advance_workflow_execution(
                self.execution["id"], expected_stage="review", **transition
            )
        with self.assertRaises(ConcurrentUpdateError):
            self.database.advance_workflow_execution(
                self.execution["id"],
                **{
                    **transition,
                    "expected_stage": "build",
                    "expected_correction_round": 1,
                },
            )

        metadata_overhead = len(canonical_json({"pad": ""}).encode("utf-8"))
        exact_metadata = {"pad": "x" * (16 * 1024 - metadata_overhead)}
        self.assertEqual(len(canonical_json(exact_metadata).encode("utf-8")), 16 * 1024)
        accepted = self.database.advance_workflow_execution(
            self.execution["id"],
            **{
                **transition,
                "expected_stage": "build",
                "metadata": exact_metadata,
            },
        )
        self.assertEqual(accepted["stage"], "review")

        oversized = self.start_execution(
            configuration_name="metadata-budget",
            external_id="workflow-director-metadata-budget",
            spec={
                "schema_version": 1,
                "review_separation": "different_profile_and_identity",
                "maintainer_approval": False,
                "validations": [],
                "max_correction_rounds": 2,
                "landing_mode": "manual",
            },
        )
        too_large = {"pad": "x" * (16 * 1024 + 1 - metadata_overhead)}
        self.assertEqual(len(canonical_json(too_large).encode("utf-8")), 16 * 1024 + 1)
        with self.assertRaises(ValidationError):
            self.database.advance_workflow_execution(
                oversized["id"],
                expected_version=oversized["version"],
                expected_stage="build",
                expected_correction_round=0,
                target_stage="review",
                target_correction_round=0,
                event_kind="workflow.review_started",
                metadata=too_large,
            )
        self.assertEqual(
            self.database.get_workflow_execution(oversized["id"])["version"],
            oversized["version"],
        )

        for invalid_round in (True, 1.5, -1, 9):
            with self.subTest(invalid_round=invalid_round):
                with self.assertRaises(ValidationError):
                    self.database.get_workflow_gate(oversized["id"], invalid_round)
                with self.assertRaises(ValidationError):
                    self.database.find_workflow_run(
                        oversized["id"], invalid_round, "producer"
                    )
        self.assertIsNone(self.database.get_workflow_gate(oversized["id"], 8))
        self.assertIsNone(
            self.database.find_workflow_run(oversized["id"], 8, "producer")
        )

    def test_correction_transition_requires_one_typed_round_cause(self) -> None:
        review = self.database.advance_workflow_execution(
            self.execution["id"],
            expected_version=self.execution["version"],
            expected_stage="build",
            expected_correction_round=0,
            target_stage="review",
            target_correction_round=0,
            event_kind="workflow.review_started",
            metadata={},
        )

        with self.assertRaisesRegex(ValidationError, "round_cause"):
            self.database.advance_workflow_execution(
                review["id"],
                expected_version=review["version"],
                expected_stage="review",
                expected_correction_round=0,
                target_stage="build",
                target_correction_round=1,
                event_kind="workflow.correction_started",
                metadata={},
            )

        cause = gate_round_cause()
        corrected = self.database.advance_workflow_execution(
            review["id"],
            expected_version=review["version"],
            expected_stage="review",
            expected_correction_round=0,
            target_stage="build",
            target_correction_round=1,
            event_kind="workflow.correction_started",
            metadata={"round_cause": cause.to_dict()},
        )
        self.assertEqual(
            corrected["events"][-1]["metadata"]["round_cause"], cause.to_dict()
        )

    def test_correction_transition_rejects_flattened_provenance_drift(self) -> None:
        review = self.database.advance_workflow_execution(
            self.execution["id"],
            expected_version=self.execution["version"],
            expected_stage="build",
            expected_correction_round=0,
            target_stage="review",
            target_correction_round=0,
            event_kind="workflow.review_started",
            metadata={},
        )
        cause = WorkflowRoundCause(
            schema_version=1,
            kind="reviewer_finding",
            finding_classes=("review_finding",),
            policy_id="gpl_" + "1" * 32,
            reviewer_run_id="run_" + "2" * 32,
            reviewer_attempt_id="att_" + "3" * 32,
            review_evidence_id="gev_" + "4" * 32,
            review_entry_id="wle_" + "5" * 32,
            scope_review_id=None,
            maintainer_review_id=None,
            gate_name=None,
        )

        with self.assertRaisesRegex(ValidationError, "contradicts round_cause"):
            self.database.advance_workflow_execution(
                review["id"],
                expected_version=review["version"],
                expected_stage="review",
                expected_correction_round=0,
                target_stage="build",
                target_correction_round=1,
                event_kind="workflow.correction_started",
                metadata={
                    "policy_id": cause.policy_id,
                    "feedback_source": "independent_review",
                    "review_evidence_id": "gev_" + "6" * 32,
                    "review_entry_id": cause.review_entry_id,
                    "round_cause": cause.to_dict(),
                },
            )

    def test_failed_producer_opens_a_ruling_without_creating_a_candidate(self) -> None:
        self.assertFalse(
            self.director().advance(
                self.execution["id"], expected_version=self.execution["version"]
            )
        )
        producer = self.database.find_workflow_run(self.execution["id"], 0, "producer")
        self.finish_run(
            producer,
            source_revision=producer["source_revision"],
            before="base\n",
            after="partial\n",
            exit_code=17,
        )

        self.assertTrue(
            self.director().advance(
                self.execution["id"], expected_version=self.execution["version"]
            )
        )

        stopped = self.database.get_workflow_execution(self.execution["id"])
        self.assertEqual(stopped["stage"], "build")
        self.assertEqual(
            [(ruling["kind"], ruling["run_id"]) for ruling in stopped["rulings"]],
            [("producer_failed", producer["id"])],
        )
        self.assertEqual(
            self.database.list_candidates(producer_run_id=producer["id"]), []
        )
        ruling = stopped["rulings"][0]
        self.assertEqual(stopped["events"][-1]["kind"], "workflow.ruling_opened")
        self.assertEqual(
            stopped["events"][-1]["metadata"],
            {
                "ruling_id": ruling["id"],
                "kind": "producer_failed",
                "correction_round": 0,
                "policy_id": None,
                "run_id": producer["id"],
                "gate_name": None,
            },
        )
        repeated = self.database.open_workflow_ruling(
            stopped["id"],
            expected_version=stopped["version"],
            kind="producer_failed",
            run_id=producer["id"],
        )
        self.assertEqual(repeated["id"], ruling["id"])
        repeated_execution = self.database.get_workflow_execution(stopped["id"])
        self.assertEqual(len(repeated_execution["rulings"]), 1)
        self.assertEqual(
            sum(
                event["kind"] == "workflow.ruling_opened"
                for event in repeated_execution["events"]
            ),
            1,
        )
        resolved = self.control.resolve_workflow_ruling(
            ruling["id"],
            expected_version=ruling["version"],
            decision="continue",
            resolved_by_handle="operator",
        )
        self.assertEqual(
            (resolved["state"], resolved["decision"]), ("resolved", "continue")
        )
        self.assertEqual(resolved["resolved_by"], "operator")
        continued = self.database.get_workflow_execution(self.execution["id"])
        self.assertEqual(continued["state"], "active")
        self.assertEqual(continued["stage"], "build")
        successor = self.database.find_workflow_run(continued["id"], 0, "producer")
        self.assertEqual(successor["predecessor_run_id"], producer["id"])
        self.assertEqual(
            continued["events"][-1]["metadata"],
            {
                "ruling_id": ruling["id"],
                "decision": "continue",
                "from_stage": "build",
                "to_stage": "build",
                "from_correction_round": 0,
                "to_correction_round": 0,
                "failure_retry_sequence": 1,
                "predecessor_run_id": producer["id"],
                "successor_run_id": successor["id"],
            },
        )
        with self.assertRaisesRegex(ConflictError, "not open"):
            self.control.resolve_workflow_ruling(
                ruling["id"],
                expected_version=resolved["version"],
                decision="continue",
                resolved_by_handle="operator",
            )

    def test_successful_producer_with_no_changes_opens_a_ruling(self) -> None:
        self.assertFalse(
            self.director().advance(
                self.execution["id"], expected_version=self.execution["version"]
            )
        )
        producer = self.database.find_workflow_run(self.execution["id"], 0, "producer")
        self.finish_run(
            producer,
            source_revision=producer["source_revision"],
            before="base\n",
            after="base\n",
        )

        self.assertTrue(
            self.director().advance(
                self.execution["id"], expected_version=self.execution["version"]
            )
        )

        stopped = self.database.get_workflow_execution(self.execution["id"])
        self.assertEqual(stopped["stage"], "build")
        self.assertEqual(
            [(ruling["kind"], ruling["run_id"]) for ruling in stopped["rulings"]],
            [("no_candidate_changes", producer["id"])],
        )
        self.assertEqual(
            self.database.list_candidates(producer_run_id=producer["id"]), []
        )
        ruling = stopped["rulings"][0]
        with self.assertRaisesRegex(ConflictError, "only a failed run"):
            self.control.resolve_workflow_ruling(
                ruling["id"],
                expected_version=ruling["version"],
                decision="continue",
                resolved_by_handle="operator",
            )

    def test_other_candidate_errors_remain_fail_closed(self) -> None:
        self.assertFalse(
            self.director().advance(
                self.execution["id"], expected_version=self.execution["version"]
            )
        )
        producer = self.database.find_workflow_run(self.execution["id"], 0, "producer")
        self.finish_run(
            producer,
            source_revision=producer["source_revision"],
            before="base\n",
            after="changed\n",
        )

        with (
            mock.patch.object(
                self.control,
                "create_candidate",
                side_effect=CandidateError("candidate store is unavailable"),
            ),
            self.assertRaisesRegex(CandidateError, "store is unavailable"),
        ):
            self.director().advance(
                self.execution["id"], expected_version=self.execution["version"]
            )

        stopped = self.database.get_workflow_execution(self.execution["id"])
        self.assertEqual(stopped["rulings"], [])
        self.assertEqual(stopped["stage"], "build")

    def test_failed_or_silent_reviewer_opens_the_exact_ruling(self) -> None:
        cases = (
            ("failed", 17, "reviewer_failed"),
            ("silent", 0, "review_verdict_missing"),
        )
        for suffix, exit_code, expected_kind in cases:
            with self.subTest(case=suffix):
                execution = self.start_execution(
                    configuration_name=f"reviewer-{suffix}",
                    external_id=f"workflow-director-reviewer-{suffix}",
                    spec={
                        "schema_version": 1,
                        "review_separation": "different_profile_and_identity",
                        "maintainer_approval": False,
                        "validations": [],
                        "max_correction_rounds": 2,
                        "landing_mode": "manual",
                    },
                )
                review, gate, reviewer = self.drive_build_to_review(
                    execution, before="base\n", after=f"{suffix}\n"
                )
                self.finish_run(
                    reviewer,
                    source_revision=self.database.get_gate_policy(gate["policy_id"])[
                        "head_revision"
                    ],
                    before=f"{suffix}\n",
                    after=f"{suffix}\n",
                    exit_code=exit_code,
                )

                self.assertTrue(
                    self.director().advance(
                        review["id"], expected_version=review["version"]
                    )
                )

                stopped = self.database.get_workflow_execution(execution["id"])
                self.assertEqual(stopped["stage"], "review")
                self.assertEqual(
                    [
                        (ruling["kind"], ruling["policy_id"], ruling["run_id"])
                        for ruling in stopped["rulings"]
                    ],
                    [(expected_kind, gate["policy_id"], reviewer["id"])],
                )

    def test_maintainer_changes_create_a_provenance_bound_correction(self) -> None:
        review, gate, reviewer = self.drive_build_to_review(
            self.execution, before="base\n", after="needs-product-change\n"
        )
        self.finish_run(
            reviewer,
            source_revision=self.database.get_gate_policy(gate["policy_id"])[
                "head_revision"
            ],
            before="needs-product-change\n",
            after="needs-product-change\n",
            review_outcome="approved",
        )
        self.assertTrue(
            self.director().advance(review["id"], expected_version=review["version"])
        )
        maintainer = self.database.get_workflow_execution(self.execution["id"])
        policy = self.database.get_gate_policy(gate["policy_id"])
        disposition = self.control.record_maintainer_review(
            gate["policy_id"],
            review_request={
                "schema_version": 1,
                "decision": "changes_requested",
                "summary": "Keep the command surface narrower.",
                "details": ["Remove the unbounded fallback before resubmitting."],
            },
            recorded_by_handle="operator",
            expected_policy_revision=policy["policy_revision"],
        )

        self.assertTrue(
            self.director().advance(
                maintainer["id"], expected_version=maintainer["version"]
            )
        )
        correction = self.database.get_workflow_execution(self.execution["id"])
        self.assertEqual(
            (correction["stage"], correction["correction_round"]), ("build", 1)
        )
        self.assert_transition_event(
            correction["events"][-1],
            kind="workflow.correction_started",
            from_stage="maintainer",
            to_stage="build",
            from_round=0,
            to_round=1,
            metadata={
                "policy_id": gate["policy_id"],
                "feedback_source": "maintainer_review",
                "maintainer_review_id": disposition["id"],
                "round_cause": {
                    "schema_version": 1,
                    "kind": "maintainer_request",
                    "finding_classes": ["product_disposition"],
                    "policy_id": gate["policy_id"],
                    "reviewer_run_id": None,
                    "reviewer_attempt_id": None,
                    "review_evidence_id": None,
                    "review_entry_id": None,
                    "scope_review_id": None,
                    "maintainer_review_id": disposition["id"],
                    "gate_name": None,
                },
            },
        )
        self.assertFalse(
            self.director().advance(
                correction["id"], expected_version=correction["version"]
            )
        )
        producer = self.database.find_workflow_run(correction["id"], 1, "producer")
        run = self.database.get_run_execution(producer["id"])
        self.assertEqual(run["changes_requested"]["source"], "maintainer_review")
        self.assertEqual(run["changes_requested"]["policy_id"], gate["policy_id"])
        self.assertEqual(
            run["changes_requested"]["maintainer_review"]["id"], disposition["id"]
        )

    def test_supervisor_keeps_one_durable_deferred_action_for_the_stage(self) -> None:
        class Coordinator:
            def execute(self, _run_id: str) -> dict[str, object]:
                return {}

            def reconcile(self, _run_id: str | None = None) -> list[dict[str, object]]:
                return []

        class Director:
            def __init__(self) -> None:
                self.calls: list[tuple[str, int]] = []

            def advance(self, execution_id: str, *, expected_version: int) -> bool:
                self.calls.append((execution_id, expected_version))
                return False

        class Transport:
            def remind_interaction(self, *_args: object, **_kwargs: object) -> int:
                return 1

        created = self.database.enqueue_supervisor_actions()
        repeated = self.database.enqueue_supervisor_actions()
        self.assertEqual(len(created), 1)
        self.assertEqual(repeated, [])
        self.assertEqual(created[0]["kind"], "workflow.advance")
        self.assertIsNone(created[0]["run_id"])
        self.assertEqual(created[0]["workflow_execution_id"], self.execution["id"])

        director = Director()
        supervisor = Supervisor(
            self.database,
            Coordinator(),
            Transport(),
            workflow_director=director,
            poll_interval=0.05,
            action_lease_seconds=10,
            action_timeout=1,
        )
        supervisor.tick(wait=True)

        action = self.database.list_supervisor_actions()[0]
        self.assertEqual(action["state"], "pending")
        self.assertEqual(action["attempt_count"], 0)
        self.assertEqual(action["max_attempts"], 4)
        self.assertEqual(director.calls, [(self.execution["id"], 1)])
        self.assertEqual(len(self.database.list_supervisor_actions()), 1)

    def test_supervisor_records_exactly_one_completed_action_per_transition(
        self,
    ) -> None:
        class Coordinator:
            @staticmethod
            def execute(_run_id: str) -> dict[str, object]:
                return {}

            @staticmethod
            def reconcile(_run_id: str | None = None) -> list[dict[str, object]]:
                return []

        class Transport:
            @staticmethod
            def remind_interaction(*_args: object, **_kwargs: object) -> int:
                return 1

        director = self.director()
        supervisor = Supervisor(
            self.database,
            Coordinator(),
            Transport(),
            workflow_director=director,
            poll_interval=0.05,
            action_lease_seconds=10,
            # This exercises accounting, not deadlines; tolerate loaded CI hosts.
            action_timeout=10,
        )
        build_action = self.database.enqueue_supervisor_actions()[0]
        self.assertFalse(director.advance(self.execution["id"], expected_version=1))
        producer = self.database.find_workflow_run(self.execution["id"], 0, "producer")
        self.finish_run(
            producer,
            source_revision=producer["source_revision"],
            before="base\n",
            after="supervised\n",
        )
        self.assertFalse(director.advance(self.execution["id"], expected_version=1))
        self.assertFalse(director.advance(self.execution["id"], expected_version=1))
        supervisor.tick(wait=True)
        self.assertEqual(
            self.database.get_supervisor_action(build_action["id"])["state"],
            "succeeded",
        )

        review = self.database.get_workflow_execution(self.execution["id"])
        reviewer = self.database.find_workflow_run(self.execution["id"], 0, "reviewer")
        gate = self.database.get_workflow_gate(self.execution["id"], 0)
        self.finish_run(
            reviewer,
            source_revision=self.database.get_gate_policy(gate["policy_id"])[
                "head_revision"
            ],
            before="supervised\n",
            after="supervised\n",
            review_outcome="approved",
        )
        review_action = self.database.enqueue_supervisor_actions()[0]
        supervisor.tick(wait=True)
        self.assertEqual(
            self.database.get_supervisor_action(review_action["id"])["state"],
            "succeeded",
        )

        maintainer = self.database.get_workflow_execution(self.execution["id"])
        policy = self.database.get_gate_policy(gate["policy_id"])
        self.control.record_maintainer_review(
            gate["policy_id"],
            review_request={
                "schema_version": 1,
                "decision": "approved",
                "summary": "The exact candidate fits the project.",
                "details": [],
            },
            recorded_by_handle="operator",
            expected_policy_revision=policy["policy_revision"],
        )
        maintainer_action = self.database.enqueue_supervisor_actions()[0]
        supervisor.tick(wait=True)

        self.assertEqual(
            self.database.get_supervisor_action(maintainer_action["id"])["state"],
            "succeeded",
        )
        landing = self.database.get_workflow_execution(self.execution["id"])
        self.assertEqual(landing["stage"], "landing")
        landing_action = self.database.enqueue_supervisor_actions()[0]
        supervisor.tick(wait=True)
        enqueued = self.database.get_workflow_execution(self.execution["id"])
        self.assertEqual(enqueued["landing"]["queue_state"], "queued")
        waiting_action = self.database.enqueue_supervisor_actions()[0]
        supervisor.tick(wait=True)

        actions = self.database.list_supervisor_actions()
        self.assertEqual(len(actions), 5)
        self.assertEqual(
            {(action["subject_version"], action["state"]) for action in actions},
            {
                (1, "succeeded"),
                (review["version"], "succeeded"),
                (maintainer["version"], "succeeded"),
                (landing["version"], "succeeded"),
                (enqueued["version"], "pending"),
            },
        )
        self.assertEqual(
            self.database.get_supervisor_action(landing_action["id"])["state"],
            "succeeded",
        )
        self.assertEqual(
            self.database.get_supervisor_action(waiting_action["id"])["state"],
            "pending",
        )
        self.assertEqual(self.database.enqueue_supervisor_actions(), [])

    def test_correction_limit_ruling_requires_explicit_resolution(self) -> None:
        review_zero = self.database.advance_workflow_execution(
            self.execution["id"],
            expected_version=1,
            expected_stage="build",
            expected_correction_round=0,
            target_stage="review",
            target_correction_round=0,
            event_kind="workflow.review_started",
            metadata={},
        )
        build_one = self.database.advance_workflow_execution(
            review_zero["id"],
            expected_version=review_zero["version"],
            expected_stage="review",
            expected_correction_round=0,
            target_stage="build",
            target_correction_round=1,
            event_kind="workflow.correction_started",
            metadata={"round_cause": gate_round_cause().to_dict()},
        )
        review_one = self.database.advance_workflow_execution(
            build_one["id"],
            expected_version=build_one["version"],
            expected_stage="build",
            expected_correction_round=1,
            target_stage="review",
            target_correction_round=1,
            event_kind="workflow.review_started",
            metadata={},
        )
        build_two = self.database.advance_workflow_execution(
            review_one["id"],
            expected_version=review_one["version"],
            expected_stage="review",
            expected_correction_round=1,
            target_stage="build",
            target_correction_round=2,
            event_kind="workflow.correction_started",
            metadata={"round_cause": gate_round_cause().to_dict()},
        )
        review_two = self.database.advance_workflow_execution(
            build_two["id"],
            expected_version=build_two["version"],
            expected_stage="build",
            expected_correction_round=2,
            target_stage="review",
            target_correction_round=2,
            event_kind="workflow.review_started",
            metadata={},
        )
        ruling = self.database.open_workflow_ruling(
            review_two["id"],
            expected_version=review_two["version"],
            kind="correction_limit",
            round_cause=gate_round_cause(),
        )

        self.assertEqual(ruling["state"], "open")
        opened = self.database.get_workflow_execution(review_two["id"])
        self.assertEqual(opened["events"][-1]["kind"], "workflow.ruling_opened")
        self.assertEqual(
            opened["events"][-1]["metadata"],
            {
                "ruling_id": ruling["id"],
                "kind": "correction_limit",
                "correction_round": 2,
                "policy_id": None,
                "run_id": None,
                "gate_name": None,
                "round_cause": gate_round_cause().to_dict(),
                "finding_class_summary": [
                    {"finding_class": "gate_error", "round_count": 3}
                ],
            },
        )
        with self.assertRaisesRegex(ConflictError, "round cause"):
            self.database.open_workflow_ruling(
                review_two["id"],
                expected_version=review_two["version"],
                kind="correction_limit",
                round_cause=gate_round_cause(policy_id="gpl_" + "e" * 32),
            )
        self.assertEqual(self.database.enqueue_supervisor_actions(), [])
        continued = self.control.resolve_workflow_ruling(
            ruling["id"],
            expected_version=1,
            decision="continue",
            resolved_by_handle="operator",
        )
        self.assertEqual(
            (continued["state"], continued["decision"]), ("resolved", "continue")
        )
        self.assertEqual(continued["resolved_by"], "operator")
        resumed = self.database.get_workflow_execution(review_two["id"])
        self.assertEqual((resumed["stage"], resumed["correction_round"]), ("build", 3))
        self.assertEqual(resumed["events"][-1]["kind"], "workflow.ruling_resolved")
        self.assertEqual(
            resumed["events"][-1]["metadata"],
            {
                "ruling_id": ruling["id"],
                "decision": "continue",
                "from_stage": "review",
                "to_stage": "build",
                "from_correction_round": 2,
                "to_correction_round": 3,
                "round_cause": gate_round_cause().to_dict(),
            },
        )
        actions = self.database.enqueue_supervisor_actions()
        self.assertEqual(len(actions), 1)
        self.assertEqual(actions[0]["subject_version"], resumed["version"])
        review_three = self.database.advance_workflow_execution(
            resumed["id"],
            expected_version=resumed["version"],
            expected_stage="build",
            expected_correction_round=3,
            target_stage="review",
            target_correction_round=3,
            event_kind="workflow.review_started",
            metadata={},
        )
        final_cause = gate_round_cause(finding_classes=("regression",))
        final_ruling = self.database.open_workflow_ruling(
            review_three["id"],
            expected_version=review_three["version"],
            kind="correction_limit",
            round_cause=final_cause,
        )
        final_opened = self.database.get_workflow_execution(review_three["id"])
        self.assertEqual(final_opened["rulings"][-1]["id"], final_ruling["id"])
        self.assertEqual(
            final_opened["events"][-1]["metadata"]["finding_class_summary"],
            [
                {"finding_class": "gate_error", "round_count": 3},
                {"finding_class": "regression", "round_count": 1},
            ],
        )

    def test_ruling_resolution_rejects_a_changed_execution(self) -> None:
        ruling = self.database.open_workflow_ruling(
            self.execution["id"],
            expected_version=self.execution["version"],
            kind="correction_limit",
            round_cause=gate_round_cause(),
        )
        moved = self.database.advance_workflow_execution(
            self.execution["id"],
            expected_version=self.execution["version"],
            expected_stage="build",
            expected_correction_round=0,
            target_stage="review",
            target_correction_round=0,
            event_kind="workflow.review_started",
            metadata={},
        )
        self.assertEqual((moved["stage"], moved["correction_round"]), ("review", 0))

        with self.assertRaisesRegex(ConflictError, "changed after the ruling"):
            self.control.resolve_workflow_ruling(
                ruling["id"],
                expected_version=ruling["version"],
                decision="continue",
                resolved_by_handle="operator",
            )
        self.assertEqual(
            self.database.get_workflow_ruling(ruling["id"])["state"], "open"
        )

    def test_cancel_is_a_supported_ruling_resolution(self) -> None:
        ruling = self.database.open_workflow_ruling(
            self.execution["id"],
            expected_version=self.execution["version"],
            kind="correction_limit",
            round_cause=gate_round_cause(),
        )

        with self.assertRaisesRegex(ValidationError, "continue decision"):
            self.control.resolve_workflow_ruling(
                ruling["id"],
                expected_version=ruling["version"],
                decision="cancel",
                resolved_by_handle="operator",
                validation_correction_review_id="mrv_" + "a" * 32,
            )
        with self.assertRaisesRegex(ConflictError, "another ruling"):
            self.control.resolve_workflow_ruling(
                ruling["id"],
                expected_version=ruling["version"],
                decision="continue",
                resolved_by_handle="operator",
                validation_correction_review_id="mrv_" + "a" * 32,
            )

        resolved = self.control.resolve_workflow_ruling(
            ruling["id"],
            expected_version=ruling["version"],
            decision="cancel",
            resolved_by_handle="operator",
        )

        self.assertEqual(
            (resolved["state"], resolved["decision"], resolved["resolved_by"]),
            ("resolved", "cancel", "operator"),
        )
        execution = self.database.get_workflow_execution(self.execution["id"])
        self.assertEqual(
            (execution["state"], execution["stage"]), ("cancelled", "build")
        )

    def test_absolute_correction_round_limit_cannot_be_overridden(self) -> None:
        execution = self.start_execution(
            configuration_name="absolute-ceiling",
            external_id="workflow-director-absolute-ceiling",
            spec={
                "schema_version": 1,
                "review_separation": "different_profile_and_identity",
                "maintainer_approval": False,
                "validations": [],
                "max_correction_rounds": 8,
                "landing_mode": "manual",
            },
        )
        current = execution
        for correction_round in range(8):
            current = self.database.advance_workflow_execution(
                current["id"],
                expected_version=current["version"],
                expected_stage="build",
                expected_correction_round=correction_round,
                target_stage="review",
                target_correction_round=correction_round,
                event_kind="workflow.review_started",
                metadata={},
            )
            current = self.database.advance_workflow_execution(
                current["id"],
                expected_version=current["version"],
                expected_stage="review",
                expected_correction_round=correction_round,
                target_stage="build",
                target_correction_round=correction_round + 1,
                event_kind="workflow.correction_started",
                metadata={"round_cause": gate_round_cause().to_dict()},
            )
        self.assertEqual((current["stage"], current["correction_round"]), ("build", 8))
        ruling = self.database.open_workflow_ruling(
            current["id"],
            expected_version=current["version"],
            kind="correction_limit",
            round_cause=gate_round_cause(),
        )

        with self.assertRaisesRegex(ConflictError, "absolute correction-round limit"):
            self.control.resolve_workflow_ruling(
                ruling["id"],
                expected_version=ruling["version"],
                decision="continue",
                resolved_by_handle="operator",
            )
        self.assertIsNone(self.database.get_workflow_gate(current["id"], 8))
        self.assertIsNone(self.database.find_workflow_run(current["id"], 8, "producer"))

    def test_director_opens_ruling_instead_of_exceeding_correction_ceiling(
        self,
    ) -> None:
        execution = self.start_execution(
            configuration_name="ceiling",
            external_id="workflow-director-ceiling",
            spec={
                "schema_version": 1,
                "review_separation": "different_profile_and_identity",
                "maintainer_approval": False,
                "validations": [],
                "max_correction_rounds": 1,
                "landing_mode": "manual",
            },
        )

        review_zero, gate_zero, reviewer_zero = self.drive_build_to_review(
            execution, before="base\n", after="ceiling-one\n"
        )
        self.finish_run(
            reviewer_zero,
            source_revision=self.database.get_gate_policy(gate_zero["policy_id"])[
                "head_revision"
            ],
            before="ceiling-one\n",
            after="ceiling-one\n",
            review_outcome="changes_requested",
        )
        self.assertTrue(
            self.director().advance(
                review_zero["id"], expected_version=review_zero["version"]
            )
        )
        correction = self.database.get_workflow_execution(execution["id"])
        review_one, gate_one, reviewer_one = self.drive_build_to_review(
            correction, before="ceiling-one\n", after="ceiling-two\n"
        )
        self.finish_run(
            reviewer_one,
            source_revision=self.database.get_gate_policy(gate_one["policy_id"])[
                "head_revision"
            ],
            before="ceiling-two\n",
            after="ceiling-two\n",
            review_outcome="changes_requested",
        )
        self.assertTrue(
            self.director().advance(
                review_one["id"], expected_version=review_one["version"]
            )
        )

        stopped = self.database.get_workflow_execution(execution["id"])
        self.assertEqual((stopped["stage"], stopped["correction_round"]), ("review", 1))
        self.assertEqual(len(stopped["rulings"]), 1)
        self.assertEqual(
            (stopped["rulings"][0]["kind"], stopped["rulings"][0]["state"]),
            ("correction_limit", "open"),
        )
        self.assertEqual(stopped["rulings"][0]["policy_id"], gate_one["policy_id"])
        self.assertTrue(
            self.director().advance(stopped["id"], expected_version=stopped["version"])
        )
        self.assertEqual(
            len(self.database.get_workflow_execution(execution["id"])["rulings"]), 1
        )
        self.assertIsNone(
            self.database.find_workflow_run(execution["id"], 2, "producer")
        )

        ruling = stopped["rulings"][0]
        self.control.resolve_workflow_ruling(
            ruling["id"],
            expected_version=ruling["version"],
            decision="continue",
            resolved_by_handle="operator",
        )
        resumed = self.database.get_workflow_execution(execution["id"])
        self.assertEqual((resumed["stage"], resumed["correction_round"]), ("build", 2))

        self.assertFalse(
            self.director().advance(resumed["id"], expected_version=resumed["version"])
        )
        replacement = self.database.find_workflow_run(execution["id"], 2, "producer")
        self.assertIsNotNone(replacement)
        run = self.database.get_run_execution(replacement["id"])
        self.assertEqual(
            (
                run["changes_requested"]["source"],
                run["changes_requested"]["policy_id"],
            ),
            ("independent_review", gate_one["policy_id"]),
        )

    def test_approved_review_reuses_exact_evidence_and_runs_validation_once(
        self,
    ) -> None:
        execution = self.start_execution(
            configuration_name="validated",
            external_id="workflow-director-validation",
            spec={
                "schema_version": 1,
                "review_separation": "different_profile_and_identity",
                "maintainer_approval": False,
                "validations": [
                    {
                        "name": "unit",
                        "image_id": "sha256:" + "9" * 64,
                        "command": ["python", "-m", "unittest"],
                    }
                ],
                "max_correction_rounds": 2,
                "landing_mode": "manual",
            },
        )
        review, gate, reviewer = self.drive_build_to_review(
            execution, before="base\n", after="validated\n"
        )
        completed = self.finish_run(
            reviewer,
            source_revision=self.database.get_gate_policy(gate["policy_id"])[
                "head_revision"
            ],
            before="validated\n",
            after="validated\n",
            review_outcome="approved",
        )
        verdict = self.database.get_typed_review_verdict(
            gate["policy_id"], reviewer["id"]
        )
        existing = self.control.record_review_evidence(
            gate["policy_id"],
            reviewer_attempt_id=verdict["reviewer_attempt_id"],
            outcome="passed",
            recorded_by_handle="operator",
            expected_policy_revision=self.database.get_gate_policy(gate["policy_id"])[
                "policy_revision"
            ],
        )
        requests: list[object] = []

        class Executor:
            @staticmethod
            def execute(request: object) -> SandboxResult:
                requests.append(request)
                return SandboxResult(
                    container_id="a" * 64,
                    container_name="validation",
                    image_id="sha256:" + "9" * 64,
                    exit_code=0,
                )

        validation = self.control.run_local_validation(
            gate["policy_id"],
            validation_name="unit",
            recorded_by_handle="operator",
            expected_policy_revision=self.database.get_gate_policy(gate["policy_id"])[
                "policy_revision"
            ],
            result_store=self.results,
            candidate_store=self.candidates,
            executor=Executor(),
        )

        class UnexpectedExecutor:
            @staticmethod
            def execute(_request: object) -> SandboxResult:
                raise AssertionError("durable validation evidence must be reused")

        director = WorkflowDirector(
            self.control, self.results, self.candidates, UnexpectedExecutor()
        )
        self.assertTrue(
            director.advance(review["id"], expected_version=review["version"])
        )

        evidence = self.database.list_gate_evidence(gate["policy_id"])
        reviews = [
            item for item in evidence if item["gate_name"] == "independent-review"
        ]
        validations = [
            item for item in evidence if item["gate_name"] == "validation:unit"
        ]
        self.assertEqual([item["id"] for item in reviews], [existing["id"]])
        self.assertEqual(len(validations), 1)
        self.assertEqual(validations[0]["outcome"], "passed")
        self.assertEqual(len(requests), 1)
        self.assertEqual(validations[0]["id"], validation["id"])
        self.assertEqual(completed["state"], "succeeded")
        landed = self.database.get_workflow_execution(execution["id"])
        self.assertEqual(landed["stage"], "landing")
        self.assert_transition_event(
            landed["events"][-1],
            kind="workflow.landing_ready",
            from_stage="review",
            to_stage="landing",
            from_round=0,
            to_round=0,
            metadata={
                "candidate_id": gate["candidate_id"],
                "policy_id": gate["policy_id"],
                "review_evidence_id": existing["id"],
                "head_revision": self.database.get_gate_policy(gate["policy_id"])[
                    "head_revision"
                ],
            },
        )

    def test_failed_validation_requires_explicit_ruling_for_each_retry(self) -> None:
        execution = self.start_execution(
            configuration_name="failing-validation",
            external_id="workflow-director-failing-validation",
            spec={
                "schema_version": 1,
                "review_separation": "different_profile_and_identity",
                "maintainer_approval": False,
                "validations": [
                    {
                        "name": "unit",
                        "image_id": "sha256:" + "9" * 64,
                        "command": ["python", "-m", "unittest"],
                    }
                ],
                "max_correction_rounds": 2,
                "landing_mode": "manual",
            },
        )
        review, gate, reviewer = self.drive_build_to_review(
            execution, before="base\n", after="invalid\n"
        )
        self.finish_run(
            reviewer,
            source_revision=self.database.get_gate_policy(gate["policy_id"])[
                "head_revision"
            ],
            before="invalid\n",
            after="invalid\n",
            review_outcome="approved",
        )

        exit_codes = [17, 23, 0]
        requests: list[object] = []

        class Executor:
            @staticmethod
            def execute(request: object) -> SandboxResult:
                requests.append(request)
                return SandboxResult(
                    container_id="b" * 64,
                    container_name="validation",
                    image_id="sha256:" + "9" * 64,
                    exit_code=exit_codes.pop(0),
                )

        director = WorkflowDirector(
            self.control, self.results, self.candidates, Executor()
        )
        self.assertTrue(
            director.advance(review["id"], expected_version=review["version"])
        )

        stopped = self.database.get_workflow_execution(execution["id"])
        self.assertEqual(stopped["stage"], "review")
        self.assertEqual(
            [
                (ruling["kind"], ruling["gate_name"], ruling["state"])
                for ruling in stopped["rulings"]
            ],
            [("validation_failed", "validation:unit", "open")],
        )
        self.assertEqual(stopped["rulings"][0]["policy_id"], gate["policy_id"])
        self.assertFalse(self.database.gate_readiness(gate["policy_id"])["ready"])

        first_failure = next(
            evidence
            for evidence in self.database.list_gate_evidence(gate["policy_id"])
            if evidence["gate_name"] == "validation:unit"
        )
        first_ruling = stopped["rulings"][0]
        self.control.resolve_workflow_ruling(
            first_ruling["id"],
            expected_version=first_ruling["version"],
            decision="continue",
            resolved_by_handle="operator",
        )
        resumed = self.database.get_workflow_execution(execution["id"])
        self.assertEqual(
            resumed["events"][-1]["metadata"]["failed_evidence_id"],
            first_failure["id"],
        )

        self.assertTrue(
            director.advance(resumed["id"], expected_version=resumed["version"])
        )
        failed_again = self.database.get_workflow_execution(execution["id"])
        self.assertEqual(len(requests), 2)
        self.assertEqual(
            [ruling["state"] for ruling in failed_again["rulings"]],
            ["resolved", "open"],
        )
        second_failure = next(
            evidence
            for evidence in self.database.list_gate_evidence(gate["policy_id"])
            if evidence["gate_name"] == "validation:unit"
        )
        self.assertNotEqual(second_failure["id"], first_failure["id"])

        self.assertTrue(
            director.advance(
                failed_again["id"], expected_version=failed_again["version"]
            )
        )
        self.assertEqual(len(requests), 2)

        second_ruling = failed_again["rulings"][-1]
        self.control.resolve_workflow_ruling(
            second_ruling["id"],
            expected_version=second_ruling["version"],
            decision="continue",
            resolved_by_handle="operator",
        )
        retry = self.database.get_workflow_execution(execution["id"])
        self.assertEqual(
            retry["events"][-1]["metadata"]["failed_evidence_id"],
            second_failure["id"],
        )
        self.assertTrue(
            director.advance(retry["id"], expected_version=retry["version"])
        )

        landed = self.database.get_workflow_execution(execution["id"])
        self.assertEqual((landed["stage"], landed["correction_round"]), ("landing", 0))
        validations = [
            evidence
            for evidence in self.database.list_gate_evidence(gate["policy_id"])
            if evidence["gate_name"] == "validation:unit"
        ]
        self.assertEqual(
            [evidence["outcome"] for evidence in validations],
            ["passed", "failed", "failed"],
        )
        self.assertEqual(len(requests), 3)

    def test_failed_validation_can_route_exact_owner_feedback_to_producer(self) -> None:
        execution = self.start_execution(
            configuration_name="validation-correction",
            external_id="workflow-director-validation-correction",
            spec={
                "schema_version": 1,
                "review_separation": "different_profile_and_identity",
                "maintainer_approval": True,
                "validations": [
                    {
                        "name": "unit",
                        "image_id": "sha256:" + "9" * 64,
                        "command": ["python", "-m", "unittest"],
                    }
                ],
                "max_correction_rounds": 2,
                "landing_mode": "manual",
            },
        )
        review, gate, reviewer = self.drive_build_to_review(
            execution, before="base\n", after="unformatted\n"
        )
        policy = self.database.get_gate_policy(gate["policy_id"])
        self.finish_run(
            reviewer,
            source_revision=policy["head_revision"],
            before="unformatted\n",
            after="unformatted\n",
            review_outcome="approved",
        )

        class Executor:
            @staticmethod
            def execute(_request: object) -> SandboxResult:
                return SandboxResult(
                    container_id="b" * 64,
                    container_name="validation",
                    image_id="sha256:" + "9" * 64,
                    exit_code=2,
                    stdout="ruff format --check failed",
                )

        director = WorkflowDirector(
            self.control, self.results, self.candidates, Executor()
        )
        self.assertTrue(
            director.advance(review["id"], expected_version=review["version"])
        )
        stopped = self.database.get_workflow_execution(execution["id"])
        ruling = stopped["rulings"][-1]
        failed_evidence = next(
            evidence
            for evidence in self.database.list_gate_evidence(gate["policy_id"])
            if evidence["gate_name"] == "validation:unit"
        )
        changes = self.control.record_maintainer_review(
            gate["policy_id"],
            review_request={
                "schema_version": 1,
                "decision": "changes_requested",
                "summary": "Correct the validation failure",
                "details": ["Format the new test signature with Ruff."],
            },
            recorded_by_handle="operator",
            expected_policy_revision=policy["policy_revision"],
        )

        self.control.resolve_workflow_ruling(
            ruling["id"],
            expected_version=ruling["version"],
            decision="continue",
            resolved_by_handle="operator",
            validation_correction_review_id=changes["id"],
        )

        correcting = self.database.get_workflow_execution(execution["id"])
        self.assertEqual(
            (correcting["stage"], correcting["correction_round"]), ("build", 1)
        )
        cause = WorkflowRoundCause.from_mapping(
            correcting["events"][-1]["metadata"]["round_cause"]
        )
        self.assertEqual(
            (
                cause.kind,
                cause.finding_classes,
                cause.policy_id,
                cause.maintainer_review_id,
            ),
            (
                "maintainer_request",
                ("validation_failure",),
                gate["policy_id"],
                changes["id"],
            ),
        )
        self.assertEqual(
            correcting["events"][-1]["metadata"]["failed_evidence_id"],
            failed_evidence["id"],
        )

        self.assertFalse(
            director.advance(correcting["id"], expected_version=correcting["version"])
        )
        correction = self.database.find_workflow_run(execution["id"], 1, "producer")
        self.assertIsNotNone(correction)
        correction_execution = self.database.get_run_execution(correction["id"])
        self.assertEqual(correction["source_revision"], policy["head_revision"])
        self.assertEqual(
            correction_execution["changes_requested"],
            {
                "policy_id": gate["policy_id"],
                "candidate_id": gate["candidate_id"],
                "source": "maintainer_review",
                "maintainer_review": changes,
            },
        )

    def test_validation_correction_rejects_feedback_from_another_actor(self) -> None:
        execution = self.start_execution(
            configuration_name="validation-correction-authority",
            external_id="workflow-director-validation-correction-authority",
            spec={
                "schema_version": 1,
                "review_separation": "different_profile_and_identity",
                "maintainer_approval": True,
                "validations": [
                    {
                        "name": "unit",
                        "image_id": "sha256:" + "9" * 64,
                        "command": ["python", "-m", "unittest"],
                    }
                ],
                "max_correction_rounds": 1,
                "landing_mode": "manual",
            },
        )
        review, gate, reviewer = self.drive_build_to_review(
            execution, before="base\n", after="invalid\n"
        )
        policy = self.database.get_gate_policy(gate["policy_id"])
        self.finish_run(
            reviewer,
            source_revision=policy["head_revision"],
            before="invalid\n",
            after="invalid\n",
            review_outcome="approved",
        )

        class Executor:
            @staticmethod
            def execute(_request: object) -> SandboxResult:
                return SandboxResult(
                    container_id="b" * 64,
                    container_name="validation",
                    image_id="sha256:" + "9" * 64,
                    exit_code=1,
                )

        director = WorkflowDirector(
            self.control, self.results, self.candidates, Executor()
        )
        self.assertTrue(
            director.advance(review["id"], expected_version=review["version"])
        )
        stopped = self.database.get_workflow_execution(execution["id"])
        ruling = stopped["rulings"][-1]
        with self.assertRaisesRegex(NotFoundError, "maintainer review"):
            self.control.resolve_workflow_ruling(
                ruling["id"],
                expected_version=ruling["version"],
                decision="continue",
                resolved_by_handle="operator",
                validation_correction_review_id="mrv_" + "f" * 32,
            )
        self.database.create_user("other-maintainer", "Other Maintainer")
        changes = self.control.record_maintainer_review(
            gate["policy_id"],
            review_request={
                "schema_version": 1,
                "decision": "changes_requested",
                "summary": "Unowned correction request",
                "details": ["Change the candidate."],
            },
            recorded_by_handle="other-maintainer",
            expected_policy_revision=policy["policy_revision"],
        )

        with self.assertRaisesRegex(ConflictError, "ruling resolver"):
            self.control.resolve_workflow_ruling(
                ruling["id"],
                expected_version=ruling["version"],
                decision="continue",
                resolved_by_handle="operator",
                validation_correction_review_id=changes["id"],
            )

        approved = self.control.record_maintainer_review(
            gate["policy_id"],
            review_request={
                "schema_version": 1,
                "decision": "approved",
                "summary": "Candidate accepted",
                "details": [],
            },
            recorded_by_handle="operator",
            expected_policy_revision=policy["policy_revision"],
        )
        with self.assertRaisesRegex(ConflictError, "current exact-policy"):
            self.control.resolve_workflow_ruling(
                ruling["id"],
                expected_version=ruling["version"],
                decision="continue",
                resolved_by_handle="operator",
                validation_correction_review_id=changes["id"],
            )
        with self.assertRaisesRegex(ConflictError, "changes-requested"):
            self.control.resolve_workflow_ruling(
                ruling["id"],
                expected_version=ruling["version"],
                decision="continue",
                resolved_by_handle="operator",
                validation_correction_review_id=approved["id"],
            )

        unchanged = self.database.get_workflow_execution(execution["id"])
        self.assertEqual(
            (unchanged["stage"], unchanged["correction_round"]), ("review", 0)
        )
        self.assertEqual(unchanged["rulings"][-1]["state"], "open")

    def test_validation_correction_respects_the_configured_round_limit(self) -> None:
        execution = self.start_execution(
            configuration_name="validation-correction-limit",
            external_id="workflow-director-validation-correction-limit",
            spec={
                "schema_version": 1,
                "review_separation": "different_profile_and_identity",
                "maintainer_approval": True,
                "validations": [
                    {
                        "name": "unit",
                        "image_id": "sha256:" + "9" * 64,
                        "command": ["python", "-m", "unittest"],
                    }
                ],
                "max_correction_rounds": 1,
                "landing_mode": "manual",
            },
        )
        review_zero, gate_zero, reviewer_zero = self.drive_build_to_review(
            execution, before="base\n", after="round-zero\n"
        )
        policy_zero = self.database.get_gate_policy(gate_zero["policy_id"])
        self.finish_run(
            reviewer_zero,
            source_revision=policy_zero["head_revision"],
            before="round-zero\n",
            after="round-zero\n",
            review_outcome="changes_requested",
        )
        director = self.director()
        self.assertTrue(
            director.advance(review_zero["id"], expected_version=review_zero["version"])
        )
        correction = self.database.get_workflow_execution(execution["id"])
        review_one, gate_one, reviewer_one = self.drive_build_to_review(
            correction, before="round-zero\n", after="round-one\n"
        )
        policy_one = self.database.get_gate_policy(gate_one["policy_id"])
        self.finish_run(
            reviewer_one,
            source_revision=policy_one["head_revision"],
            before="round-one\n",
            after="round-one\n",
            review_outcome="approved",
        )

        class FailingExecutor:
            @staticmethod
            def execute(_request: object) -> SandboxResult:
                return SandboxResult(
                    container_id="b" * 64,
                    container_name="validation",
                    image_id="sha256:" + "9" * 64,
                    exit_code=1,
                )

        validation_director = WorkflowDirector(
            self.control, self.results, self.candidates, FailingExecutor()
        )
        self.assertTrue(
            validation_director.advance(
                review_one["id"], expected_version=review_one["version"]
            )
        )
        stopped = self.database.get_workflow_execution(execution["id"])
        ruling = stopped["rulings"][-1]
        changes = self.control.record_maintainer_review(
            gate_one["policy_id"],
            review_request={
                "schema_version": 1,
                "decision": "changes_requested",
                "summary": "Another correction is required",
                "details": ["Correct the validation failure."],
            },
            recorded_by_handle="operator",
            expected_policy_revision=policy_one["policy_revision"],
        )

        with self.assertRaisesRegex(ConflictError, "correction-round limit"):
            self.control.resolve_workflow_ruling(
                ruling["id"],
                expected_version=ruling["version"],
                decision="continue",
                resolved_by_handle="operator",
                validation_correction_review_id=changes["id"],
            )

        unchanged = self.database.get_workflow_execution(execution["id"])
        self.assertEqual(
            (unchanged["stage"], unchanged["correction_round"]), ("review", 1)
        )
        self.assertEqual(unchanged["rulings"][-1]["state"], "open")


if __name__ == "__main__":
    unittest.main()
