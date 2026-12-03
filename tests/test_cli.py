from __future__ import annotations

import argparse
import io
import json
import os
import signal
import sqlite3
import subprocess
import sys
import tempfile
import tomllib
import unittest
from contextlib import redirect_stderr, redirect_stdout
from pathlib import Path
from types import SimpleNamespace
from typing import Any
from unittest import mock

from magic_glass_box.advisory import AdvisoryConfigurationSpec
from magic_glass_box.cli import (
    InputError,
    _build_run_coordinator,
    _emit,
    _handle_sigterm,
    _json_file,
    _krab_object,
    _serve_control_room,
    _serve_supervisor,
    _TerminationRequested,
    _text_file,
    build_parser,
    main,
)
from magic_glass_box.db import SCHEMA_VERSION, Database
from magic_glass_box.discovery import DiscoveryConfigurationSpec
from magic_glass_box.domain import (
    AgentProfileSpec,
    ProjectContext,
    SupervisionPolicy,
    WorkItemEnvelope,
)
from magic_glass_box.gateway import GatewayError
from magic_glass_box.inference import InferenceConnectorError
from magic_glass_box.krab import ActivityPage
from magic_glass_box.worker_transport import WorkerTransportError
from magic_glass_box.workflow_closeout import WorkflowCloseoutDeclaration
from magic_glass_box.workflow_policy import (
    WorkflowActivationSpec,
    WorkflowPolicySpec,
)
from magic_glass_box.workflows import WorkflowConfigurationSpec


class FakeDatabase:
    def __init__(self) -> None:
        self.path = Path("fake-control-plane.db")
        self.calls: list[tuple[str, dict[str, object]]] = []

    def status(self) -> dict[str, object]:
        self.calls.append(("status", {}))
        return {"operation": "status"}

    def get_run(self, run_id: str) -> dict[str, object]:
        self.calls.append(("run.show", {"run_id": run_id}))
        return {"operation": "run.show", "run_id": run_id}

    def get_provider_grant(self, name: str) -> dict[str, object]:
        self.calls.append(("provider.show", {"name": name}))
        return {"operation": "provider.show", "name": name}

    def get_attempt_result(self, attempt_id: str) -> dict[str, object]:
        self.calls.append(("result.show", {"attempt_id": attempt_id}))
        return {
            "attempt_id": attempt_id,
            "content_sha256": "a" * 64,
            "operation": "result.show",
        }


class FakeControlPlane:
    def __init__(self) -> None:
        self.database = FakeDatabase()
        self.calls: list[tuple[str, dict[str, object]]] = []

    def _called(self, operation: str, **kwargs: object) -> dict[str, object]:
        self.calls.append((operation, kwargs))
        return {"operation": operation}

    def initialize(self) -> dict[str, object]:
        return self._called("init")

    def control_room_snapshot(self, **kwargs: object) -> dict[str, object]:
        return self._called("control-room.show", **kwargs)

    def create_user(self, handle: str, display_name: str | None) -> dict[str, object]:
        return self._called("user.add", handle=handle, display_name=display_name)

    def create_worker_storage_pool(
        self, name: str, **kwargs: object
    ) -> dict[str, object]:
        return self._called("worker-storage.pool-add", name=name, **kwargs)

    def get_worker_storage_pool(self, name: str) -> dict[str, object]:
        return self._called("worker-storage.pool-show", name=name)

    def list_worker_storage_pools(self) -> list[dict[str, object]]:
        self.calls.append(("worker-storage.pool-list", {}))
        return []

    def revoke_worker_storage_pool(
        self, name: str, **kwargs: object
    ) -> dict[str, object]:
        return self._called("worker-storage.pool-revoke", name=name, **kwargs)

    def add_krab_instance(
        self, name: str, url: str, *, schema_contract: int
    ) -> dict[str, object]:
        return self._called(
            "krab.instance-add",
            name=name,
            url=url,
            schema_contract=schema_contract,
        )

    def select_krab_schema_contract(
        self, instance: str, **kwargs: object
    ) -> dict[str, object]:
        return self._called("krab.instance-contract", instance=instance, **kwargs)

    def add_krab_identity(self, **kwargs: object) -> dict[str, object]:
        return self._called("krab.identity-add", **kwargs)

    def project_activity(self, **kwargs: object) -> ActivityPage:
        self.calls.append(("krab.activity", kwargs))
        return ActivityPage("box-project", 0, 0, ())

    def krab_projects(self, **kwargs: object) -> tuple[dict[str, object], ...]:
        self.calls.append(("krab.projects", kwargs))
        return ({"project_key": "box-project", "role": "coordinator"},)

    def krab_sessions(self, **kwargs: object) -> tuple[dict[str, object], ...]:
        self.calls.append(("krab.sessions", kwargs))
        return ({"session_id": "ses_" + "1" * 32},)

    def krab_work_claims(self, **kwargs: object) -> dict[str, object]:
        self.calls.append(("krab.claims", kwargs))
        return {"project_key": "box-project", "kind": "issue", "claims": []}

    def submit_krab_work_claim(self, **kwargs: object) -> dict[str, object]:
        return self._called("krab.claim-submit", **kwargs)

    def review_krab_work_claim(self, **kwargs: object) -> dict[str, object]:
        return self._called("krab.claim-review", **kwargs)

    def create_krab_session(self, **kwargs: object) -> dict[str, object]:
        return self._called("krab.session-create", **kwargs)

    def close_krab_session(self, **kwargs: object) -> dict[str, object]:
        return self._called("krab.session-close", **kwargs)

    def krab_inbox(self, **kwargs: object) -> dict[str, object]:
        return self._called("krab.inbox", **kwargs)

    def ack_krab_inbox(self, **kwargs: object) -> dict[str, object]:
        return self._called("krab.inbox-ack", **kwargs)

    def send_krab_item(self, **kwargs: object) -> dict[str, object]:
        return self._called("krab.send", **kwargs)

    def get_krab_item(self, **kwargs: object) -> dict[str, object]:
        return self._called("krab.item-show", **kwargs)

    def change_krab_item_status(self, **kwargs: object) -> dict[str, object]:
        return self._called("krab.item-status", **kwargs)

    def accept_interaction_response(
        self, interaction_id: str, **kwargs: object
    ) -> SimpleNamespace:
        self.calls.append(
            ("interaction.answer", {"interaction_id": interaction_id, **kwargs})
        )
        return SimpleNamespace(
            interaction_id=interaction_id,
            run_id="run_" + "2" * 32,
            response_item_id=kwargs["response_item_id"],
            interaction_state="answered",
            interaction_version=2,
            run_state="queued",
            run_version=5,
            untrusted_title="PRIVATE RESPONSE TITLE",
            untrusted_body="PRIVATE RESPONSE BODY",
            content_risk_flags=("untrusted",),
        )

    def register_project(self, **kwargs: object) -> dict[str, object]:
        return self._called("project.add", **kwargs)

    def revise_project_context(self, **kwargs: object) -> dict[str, object]:
        return self._called("project.revise", **kwargs)

    def create_agent_profile(self, **kwargs: object) -> dict[str, object]:
        return self._called("profile.add", **kwargs)

    def revise_agent_profile(self, **kwargs: object) -> dict[str, object]:
        return self._called("profile.revise", **kwargs)

    def create_workflow_configuration(self, **kwargs: object) -> dict[str, object]:
        return self._called("workflow.config-create", **kwargs)

    def revise_workflow_configuration(self, **kwargs: object) -> dict[str, object]:
        return self._called("workflow.config-revise", **kwargs)

    def get_workflow_configuration(self, **kwargs: object) -> dict[str, object]:
        return self._called("workflow.config-show", **kwargs)

    def list_workflow_configurations(self, **kwargs: object) -> dict[str, object]:
        return self._called("workflow.config-list", **kwargs)

    def create_workflow_policy(self, **kwargs: object) -> dict[str, object]:
        return self._called("workflow.policy-create", **kwargs)

    def revise_workflow_policy(self, **kwargs: object) -> dict[str, object]:
        return self._called("workflow.policy-revise", **kwargs)

    def get_workflow_policy(self, **kwargs: object) -> dict[str, object]:
        return self._called("workflow.policy-show", **kwargs)

    def list_workflow_policies(self) -> dict[str, object]:
        return self._called("workflow.policy-list")

    def create_workflow_activation(self, **kwargs: object) -> dict[str, object]:
        return self._called("workflow.activation-create", **kwargs)

    def revise_workflow_activation(self, **kwargs: object) -> dict[str, object]:
        return self._called("workflow.activation-revise", **kwargs)

    def get_workflow_activation(self, **kwargs: object) -> dict[str, object]:
        return self._called("workflow.activation-show", **kwargs)

    def list_workflow_activations(self, **kwargs: object) -> dict[str, object]:
        return self._called("workflow.activation-list", **kwargs)

    def get_workflow_manual_wake(self, wake_id: str) -> dict[str, object]:
        return self._called("workflow.wake-show", wake_id=wake_id)

    def list_workflow_manual_wakes(self, **kwargs: object) -> dict[str, object]:
        return self._called("workflow.wake-list", **kwargs)

    def acknowledge_workflow_manual_wake(
        self, wake_id: str, **kwargs: object
    ) -> dict[str, object]:
        return self._called("workflow.wake-ack", wake_id=wake_id, **kwargs)

    def transition_workflow_manual_wake(
        self, wake_id: str, **kwargs: object
    ) -> dict[str, object]:
        return self._called("workflow.wake-transition", wake_id=wake_id, **kwargs)

    def record_workflow_wake_availability(
        self, wake_id: str, **kwargs: object
    ) -> dict[str, object]:
        return self._called("workflow.wake-availability", wake_id=wake_id, **kwargs)

    def declare_workflow_closeout(
        self, execution_id: str, **kwargs: object
    ) -> dict[str, object]:
        return self._called(
            "workflow.closeout-declare", execution_id=execution_id, **kwargs
        )

    def get_workflow_closeout_obligation(self, obligation_id: str) -> dict[str, object]:
        return self._called("workflow.obligation-show", obligation_id=obligation_id)

    def list_workflow_closeout_obligations(self, **kwargs: object) -> dict[str, object]:
        return self._called("workflow.obligation-list", **kwargs)

    def resolve_workflow_closeout_obligation(
        self, obligation_id: str, **kwargs: object
    ) -> dict[str, object]:
        return self._called(
            "workflow.obligation-resolve", obligation_id=obligation_id, **kwargs
        )

    def start_workflow_execution(self, **kwargs: object) -> dict[str, object]:
        return self._called("workflow.start", **kwargs)

    def get_workflow_execution(self, execution_id: str) -> dict[str, object]:
        return self._called("workflow.show", execution_id=execution_id)

    def list_workflow_executions(self, **kwargs: object) -> dict[str, object]:
        return self._called("workflow.list", **kwargs)

    def cancel_workflow_execution(
        self, execution_id: str, **kwargs: object
    ) -> dict[str, object]:
        return self._called("workflow.cancel", execution_id=execution_id, **kwargs)

    def create_discovery_configuration(self, **kwargs: object) -> dict[str, object]:
        return self._called("discovery.config-create", **kwargs)

    def revise_discovery_configuration(self, **kwargs: object) -> dict[str, object]:
        return self._called("discovery.config-revise", **kwargs)

    def get_discovery_configuration(self, **kwargs: object) -> dict[str, object]:
        return self._called("discovery.config-show", **kwargs)

    def list_discovery_configurations(self, **kwargs: object) -> dict[str, object]:
        return self._called("discovery.config-list", **kwargs)

    def start_discovery_execution(self, **kwargs: object) -> dict[str, object]:
        return self._called("discovery.start", **kwargs)

    def get_discovery_execution(self, execution_id: str) -> dict[str, object]:
        return self._called("discovery.show", execution_id=execution_id)

    def list_discovery_executions(self, **kwargs: object) -> dict[str, object]:
        return self._called("discovery.list", **kwargs)

    def cancel_discovery_execution(
        self, execution_id: str, **kwargs: object
    ) -> dict[str, object]:
        return self._called("discovery.cancel", execution_id=execution_id, **kwargs)

    def create_advisory_configuration(self, **kwargs: object) -> dict[str, object]:
        return self._called("advisory.config-create", **kwargs)

    def revise_advisory_configuration(self, **kwargs: object) -> dict[str, object]:
        return self._called("advisory.config-revise", **kwargs)

    def get_advisory_configuration(self, **kwargs: object) -> dict[str, object]:
        return self._called("advisory.config-show", **kwargs)

    def list_advisory_configurations(self, **kwargs: object) -> dict[str, object]:
        return self._called("advisory.config-list", **kwargs)

    def start_advisory_execution(self, **kwargs: object) -> dict[str, object]:
        return self._called("advisory.start", **kwargs)

    def get_advisory_execution(self, execution_id: str) -> dict[str, object]:
        return self._called("advisory.show", execution_id=execution_id)

    def list_advisory_executions(self, **kwargs: object) -> dict[str, object]:
        return self._called("advisory.list", **kwargs)

    def cancel_advisory_execution(
        self, execution_id: str, **kwargs: object
    ) -> dict[str, object]:
        return self._called("advisory.cancel", execution_id=execution_id, **kwargs)

    def get_workflow_ruling(self, ruling_id: str) -> dict[str, object]:
        return self._called("workflow.ruling-show", ruling_id=ruling_id)

    def resolve_workflow_ruling(
        self, ruling_id: str, **kwargs: object
    ) -> dict[str, object]:
        return self._called("workflow.ruling-resolve", ruling_id=ruling_id, **kwargs)

    def configure_workflow_provider_landing(
        self, execution_id: str, **kwargs: object
    ) -> dict[str, object]:
        return self._called(
            "workflow.provider-target", execution_id=execution_id, **kwargs
        )

    def configure_workflow_provider_intent(
        self, execution_id: str, **kwargs: object
    ) -> dict[str, object]:
        return self._called(
            "workflow.provider-intent", execution_id=execution_id, **kwargs
        )

    def issue_workflow_manual_landing(
        self, execution_id: str, **kwargs: object
    ) -> dict[str, object]:
        return self._called("workflow.manual-plan", execution_id=execution_id, **kwargs)

    def revoke_provider_grant(self, name: str, **kwargs: object) -> dict[str, object]:
        return self._called("provider.revoke", name=name, **kwargs)

    def import_work_item(self, **kwargs: object) -> dict[str, object]:
        return self._called("work-item.import", **kwargs)

    def import_work_item_from_service_operation(
        self, **kwargs: object
    ) -> dict[str, object]:
        return self._called("work-item.import-operation", **kwargs)

    def get_work_item(self, work_item_id: str) -> dict[str, object]:
        return self._called("work-item.show", work_item_id=work_item_id)

    def complete_work_item(
        self, work_item_id: str, **kwargs: object
    ) -> dict[str, object]:
        return self._called("work-item.complete", work_item_id=work_item_id, **kwargs)

    def reopen_work_item(
        self, work_item_id: str, **kwargs: object
    ) -> dict[str, object]:
        return self._called("work-item.reopen", work_item_id=work_item_id, **kwargs)

    def create_run(self, **kwargs: object) -> dict[str, object]:
        return self._called("run.create", **kwargs)

    def request_run_cancellation(
        self, run_id: str, **kwargs: object
    ) -> dict[str, object]:
        return self._called("run.cancel", run_id=run_id, **kwargs)

    def retry_run(self, run_id: str, **kwargs: object) -> dict[str, object]:
        return self._called("run.retry", run_id=run_id, **kwargs)

    def reassign_run(self, run_id: str, **kwargs: object) -> dict[str, object]:
        return self._called("run.reassign", run_id=run_id, **kwargs)

    def create_candidate(self, attempt_id: str, **kwargs: object) -> dict[str, object]:
        return self._called("candidate.create", attempt_id=attempt_id, **kwargs)

    def get_candidate(self, candidate_id: str, **kwargs: object) -> dict[str, object]:
        return self._called("candidate.show", candidate_id=candidate_id, **kwargs)

    def list_candidates(self, **kwargs: object) -> dict[str, object]:
        return self._called("candidate.list", **kwargs)

    def create_gate_policy(
        self, candidate_id: str, policy: object, **kwargs: object
    ) -> dict[str, object]:
        return self._called(
            "gate.policy-create", candidate_id=candidate_id, policy=policy, **kwargs
        )

    def get_gate_policy(self, policy_id: str) -> dict[str, object]:
        return self._called("gate.policy-show", policy_id=policy_id)

    def list_gate_policies(self, **kwargs: object) -> dict[str, object]:
        return self._called("gate.policy-list", **kwargs)

    def create_review_run(self, policy_id: str, **kwargs: object) -> dict[str, object]:
        return self._called("gate.review-create", policy_id=policy_id, **kwargs)

    def record_review_evidence(
        self, policy_id: str, **kwargs: object
    ) -> dict[str, object]:
        return self._called("gate.review-record", policy_id=policy_id, **kwargs)

    def record_maintainer_review(
        self, policy_id: str, **kwargs: object
    ) -> dict[str, object]:
        return self._called("gate.maintainer-record", policy_id=policy_id, **kwargs)

    def list_maintainer_reviews(
        self, policy_id: str, **kwargs: object
    ) -> dict[str, object]:
        return self._called("gate.maintainer-list", policy_id=policy_id, **kwargs)

    def create_changes_run(self, policy_id: str, **kwargs: object) -> dict[str, object]:
        return self._called("gate.changes-create", policy_id=policy_id, **kwargs)

    def run_local_validation(
        self, policy_id: str, **kwargs: object
    ) -> dict[str, object]:
        return self._called("gate.validate", policy_id=policy_id, **kwargs)

    def list_gate_evidence(self, policy_id: str, **kwargs: object) -> dict[str, object]:
        return self._called("gate.evidence-list", policy_id=policy_id, **kwargs)

    def gate_readiness(self, policy_id: str) -> dict[str, object]:
        return self._called("gate.readiness", policy_id=policy_id)

    def add_landing_dependency(
        self,
        dependent_work_item_id: str,
        prerequisite_work_item_id: str,
        **kwargs: object,
    ) -> dict[str, object]:
        return self._called(
            "integration.dependency-add",
            dependent_work_item_id=dependent_work_item_id,
            prerequisite_work_item_id=prerequisite_work_item_id,
            **kwargs,
        )

    def remove_landing_dependency(
        self, dependency_id: str, **kwargs: object
    ) -> dict[str, object]:
        return self._called(
            "integration.dependency-remove", dependency_id=dependency_id, **kwargs
        )

    def list_landing_dependencies(self, **kwargs: object) -> dict[str, object]:
        return self._called("integration.dependency-list", **kwargs)

    def enqueue_integration(
        self, policy_id: str, **kwargs: object
    ) -> dict[str, object]:
        return self._called("integration.enqueue", policy_id=policy_id, **kwargs)

    def get_integration_queue_item(self, queue_item_id: str) -> dict[str, object]:
        return self._called("integration.show", queue_item_id=queue_item_id)

    def list_integration_queue(self, **kwargs: object) -> dict[str, object]:
        return self._called("integration.list", **kwargs)

    def refold_integration_item(
        self, queue_item_id: str, **kwargs: object
    ) -> dict[str, object]:
        return self._called("integration.refold", queue_item_id=queue_item_id, **kwargs)

    def activate_integration_fold(
        self, queue_item_id: str, **kwargs: object
    ) -> dict[str, object]:
        return self._called(
            "integration.activate", queue_item_id=queue_item_id, **kwargs
        )

    def claim_integration_item(
        self, queue_item_id: str, **kwargs: object
    ) -> dict[str, object]:
        return self._called("integration.claim", queue_item_id=queue_item_id, **kwargs)

    def release_integration_claim(
        self, queue_item_id: str, **kwargs: object
    ) -> dict[str, object]:
        return self._called(
            "integration.release", queue_item_id=queue_item_id, **kwargs
        )

    def cancel_integration_item(
        self, queue_item_id: str, **kwargs: object
    ) -> dict[str, object]:
        return self._called("integration.cancel", queue_item_id=queue_item_id, **kwargs)

    def issue_landing_plan(
        self, queue_item_id: str, **kwargs: object
    ) -> dict[str, object]:
        return self._called("integration.plan", queue_item_id=queue_item_id, **kwargs)

    def get_landing_plan(self, plan_id: str) -> dict[str, object]:
        return self._called("integration.plan-show", plan_id=plan_id)

    def reissue_landing_plan_nonce(
        self, plan_id: str, **kwargs: object
    ) -> dict[str, object]:
        return self._called("integration.plan-reissue", plan_id=plan_id, **kwargs)

    def record_landing_receipt(
        self, request: object, **kwargs: object
    ) -> dict[str, object]:
        return self._called("integration.receipt", request=request, **kwargs)

    def issue_provider_landing(
        self, queue_item_id: str, **kwargs: object
    ) -> dict[str, object]:
        return self._called(
            "integration.provider-issue", queue_item_id=queue_item_id, **kwargs
        )

    def get_provider_landing(self, provider_landing_id: str) -> dict[str, object]:
        return self._called(
            "integration.provider-show",
            provider_landing_id=provider_landing_id,
        )

    def execute_provider_landing(
        self, provider_landing_id: str, **kwargs: object
    ) -> dict[str, object]:
        return self._called(
            "integration.provider-execute",
            provider_landing_id=provider_landing_id,
            **kwargs,
        )

    def settle_provider_landing(
        self, provider_landing_id: str, **kwargs: object
    ) -> dict[str, object]:
        return self._called(
            "integration.provider-settle",
            provider_landing_id=provider_landing_id,
            **kwargs,
        )


class FakeRunCoordinator:
    def __init__(self) -> None:
        self.calls: list[tuple[str, object]] = []

    def execute(
        self, run_id: str, *, runtime_adapter: str | None = None
    ) -> dict[str, object]:
        self.calls.append(
            (
                "execute",
                run_id
                if runtime_adapter is None
                else {"run_id": run_id, "runtime_adapter": runtime_adapter},
            )
        )
        return {"operation": "run.execute", "run_id": run_id}

    def reconcile(self, run_id: str | None = None) -> list[dict[str, object]]:
        self.calls.append(("reconcile", {} if run_id is None else run_id))
        return [{"operation": "run.reconcile"}]


class FakeSupervisor:
    def __init__(self) -> None:
        self.supervisor_id = "supervisor-test"
        self.run_calls = 0
        self.close_calls: list[bool] = []

    def run_forever(self) -> None:
        self.run_calls += 1
        raise KeyboardInterrupt

    def close(self, *, wait: bool = True) -> bool:
        self.close_calls.append(wait)
        return True


class FakeResultStore:
    def __init__(self) -> None:
        self.calls: list[tuple[str, dict[str, object]]] = []

    def inspect(self, attempt_id: str, **kwargs: object) -> object:
        self.calls.append(("inspect", {"attempt_id": attempt_id, **kwargs}))
        return object()

    def apply(
        self, attempt_id: str, repository: Path, **kwargs: object
    ) -> dict[str, object]:
        self.calls.append(
            (
                "apply",
                {"attempt_id": attempt_id, "repository": repository, **kwargs},
            )
        )
        return {"operation": "result.apply", "attempt_id": attempt_id}


class FakeCandidateStore:
    pass


class CLITests(unittest.TestCase):
    def setUp(self) -> None:
        self.temporary = tempfile.TemporaryDirectory()
        self.addCleanup(self.temporary.cleanup)
        self.database = Path(self.temporary.name) / "control-plane.db"

    def invoke(self, *arguments: str) -> tuple[int, dict[str, object], str]:
        stdout = io.StringIO()
        stderr = io.StringIO()
        with redirect_stdout(stdout), redirect_stderr(stderr):
            status = main(["--db", str(self.database), *arguments])
        output = stdout.getvalue() or stderr.getvalue()
        return status, json.loads(output), stderr.getvalue()

    def test_version_uses_distribution_metadata_without_command_or_database(
        self,
    ) -> None:
        stdout = io.StringIO()
        with (
            mock.patch("magic_glass_box.cli.version", return_value="9.8.7") as metadata,
            mock.patch("magic_glass_box.cli.Database") as database,
            redirect_stdout(stdout),
            self.assertRaises(SystemExit) as raised,
        ):
            main(["--version"])
        self.assertEqual(raised.exception.code, 0)
        self.assertEqual(stdout.getvalue(), "magic-glass-box 9.8.7\n")
        metadata.assert_called_once_with("magic-glass-box")
        database.assert_not_called()

    def test_version_is_documented_in_top_level_help(self) -> None:
        self.assertIn("--version", build_parser().format_help())

    def test_version_matches_for_console_and_module_entry_points(self) -> None:
        root = Path(__file__).resolve().parents[1]
        project = tomllib.loads((root / "pyproject.toml").read_text(encoding="utf-8"))
        entry_point = project["project"]["scripts"]["magic-glass-box"]
        fixture = Path(self.temporary.name)
        metadata = fixture / "magic_glass_box-9.8.7.dist-info"
        metadata.mkdir()
        (metadata / "METADATA").write_text(
            "Metadata-Version: 2.1\nName: magic-glass-box\nVersion: 9.8.7\n",
            encoding="utf-8",
        )
        (metadata / "entry_points.txt").write_text(
            f"[console_scripts]\nmagic-glass-box = {entry_point}\n",
            encoding="utf-8",
        )
        console = fixture / "magic-glass-box"
        console.write_text(
            "import sys\n"
            "from importlib.metadata import distribution\n"
            "entries = distribution('magic-glass-box').entry_points\n"
            "entry = next(entry for entry in entries "
            "if entry.group == 'console_scripts' and entry.name == 'magic-glass-box')\n"
            "sys.exit(entry.load()())\n",
            encoding="utf-8",
        )
        environment = {
            **os.environ,
            "PYTHONPATH": os.pathsep.join((str(fixture), str(root / "src"))),
            "PYTHONDONTWRITEBYTECODE": "1",
        }
        for arguments in ([str(console)], ["-m", "magic_glass_box"]):
            with self.subTest(arguments=arguments):
                result = subprocess.run(  # noqa: S603 -- test-controlled interpreter and arguments
                    [sys.executable, *arguments, "--version"],
                    cwd=fixture,
                    env=environment,
                    capture_output=True,
                    text=True,
                    timeout=30,
                    check=False,
                )
                self.assertEqual(result.returncode, 0, result.stderr)
                self.assertEqual(result.stdout, "magic-glass-box 9.8.7\n")
                self.assertEqual(result.stderr, "")
        self.assertEqual(
            sorted(path.name for path in fixture.iterdir()),
            [console.name, metadata.name],
        )

    def test_json_output_preserves_unicode_for_human_readability(self) -> None:
        stream = io.StringIO()
        _emit({"message": "café"}, stream=stream)
        self.assertEqual(stream.getvalue(), '{\n  "message": "café"\n}\n')

    def test_krab_text_files_are_bounded_utf8_and_nonempty(self) -> None:
        path = Path(self.temporary.name) / "message.txt"
        path.write_text("café", encoding="utf-8")
        self.assertEqual(
            _text_file(path, maximum=16, label="Krab body"),
            "café",
        )
        self.assertEqual(
            _krab_object(ActivityPage("box-project", 0, 0, ())),
            {
                "project_key": "box-project",
                "after": 0,
                "next_cursor": 0,
                "events": (),
            },
        )

        cases = (
            (b"", "between 1 and 4 bytes"),
            (b"12345", "between 1 and 4 bytes"),
            (b"\xff", "must be UTF-8"),
            (b"a\x00b", "must not contain NUL"),
        )
        for raw, message in cases:
            path.write_bytes(raw)
            with (
                self.subTest(raw=raw),
                self.assertRaisesRegex(InputError, message),
            ):
                _text_file(path, maximum=4, label="Krab body")

        with self.assertRaisesRegex(InputError, "cannot read"):
            _text_file(path.with_name("missing.txt"), maximum=4, label="Krab body")

    def test_parser_exposes_the_documented_command_help_contract(self) -> None:
        parser = build_parser()
        self.assertEqual(parser.prog, "magic-glass-box")
        self.assertEqual(
            parser.description,
            "Magic Glass Box control-plane administration",
        )
        database_action = next(
            action for action in parser._actions if action.dest == "db"
        )
        self.assertEqual(database_action.help, "control-plane database path")

        expected = {
            (): (
                "command",
                True,
                (
                    ("init", "initialize the private state database"),
                    ("status", "validate state and show object counts"),
                    ("backup", "create and restore coherent state backups"),
                    ("control-room", "inspect redacted operational state"),
                    ("user", "manage local users"),
                    ("worker-storage", "manage quota-backed worker storage"),
                    ("krab", "manage and query Krab connections"),
                    ("project", "manage project context"),
                    ("profile", "manage agent profiles"),
                    ("workflow", "manage bounded workflow prescriptions"),
                    ("discovery", "manage bounded Discovery prescriptions"),
                    ("advisory", "manage bounded advisory review prescriptions"),
                    (
                        "inference-connector",
                        "manage credential-isolated inference connectors",
                    ),
                    (
                        "service-sidecar",
                        "manage provider-neutral service sidecars and operations",
                    ),
                    (
                        "capability",
                        "bind project capabilities to explicit controllers",
                    ),
                    ("provider", "manage scoped provider grants"),
                    ("work-item", "manage durable work items"),
                    ("interaction", "resolve durable agent interactions"),
                    ("run", "manage agent runs"),
                    ("supervisor", "run the autonomous control loop"),
                    ("result", "inspect and apply retained work"),
                    ("candidate", "materialize and inspect trusted candidates"),
                    ("gate", "manage exact-input integration gates"),
                    (
                        "integration",
                        "order, refold, and land exact candidates",
                    ),
                ),
            ),
            ("backup",): (
                "backup_command",
                True,
                (
                    ("create", "create one coherent private state backup"),
                    ("verify", "verify one state backup without restoring it"),
                    (
                        "restore",
                        "restore one backup into a new private state directory",
                    ),
                ),
            ),
            ("user",): (
                "user_command",
                True,
                (("add", "add a local user"),),
            ),
            ("worker-storage",): (
                "worker_storage_command",
                True,
                (
                    ("pool-add", "register one immutable enforcement pool"),
                    ("pool-show", "show one storage pool and reservations"),
                    ("pool-list", "list registered worker storage pools"),
                    ("pool-revoke", "revoke one unused enforcement pool"),
                ),
            ),
            ("control-room",): (
                "control_room_command",
                True,
                (
                    ("show", "show one consistent redacted snapshot"),
                    ("serve", "serve the interactive loopback control room"),
                ),
            ),
            ("krab",): (
                "krab_command",
                True,
                (
                    ("instance-add", "add a Krab origin"),
                    ("instance-contract", "select a Krab wire contract"),
                    (
                        "identity-add",
                        "verify and retain a Krab credential reference",
                    ),
                    ("activity", "read metadata-only project activity"),
                    ("projects", "list projects visible to one Krab identity"),
                    ("sessions", "list sessions visible in one Krab project"),
                    ("claims", "read one bounded Krab work-claim queue"),
                    ("claim-submit", "atomically submit one claim for review"),
                    ("claim-review", "atomically record one claim verdict"),
                    ("session-create", "create a bounded Krab session"),
                    ("session-close", "close a terminal Krab session"),
                    ("inbox", "read one identity's bounded project inbox"),
                    ("inbox-ack", "acknowledge handled inbox events"),
                    ("send", "send one bounded Krab session item"),
                    ("item-show", "read one Krab session item"),
                    ("item-status", "transition one Krab session item"),
                ),
            ),
            ("project",): (
                "project_command",
                True,
                (
                    ("add", "verify and register a visible Krab project"),
                    ("revise", "append an immutable project-context revision"),
                ),
            ),
            ("profile",): (
                "profile_command",
                True,
                (
                    ("add", "create a versioned agent profile"),
                    ("revise", "append an immutable profile revision"),
                ),
            ),
            ("workflow",): (
                "workflow_command",
                True,
                (
                    (
                        "policy-create",
                        "create a portable workflow policy",
                    ),
                    (
                        "policy-revise",
                        "append an immutable workflow policy revision",
                    ),
                    (
                        "policy-show",
                        "show one portable workflow policy revision",
                    ),
                    ("policy-list", "list latest portable workflow policies"),
                    (
                        "activation-create",
                        "activate one exact policy for a project",
                    ),
                    (
                        "activation-revise",
                        "append an owner-acknowledged activation revision",
                    ),
                    (
                        "activation-show",
                        "show one project workflow activation revision",
                    ),
                    (
                        "activation-list",
                        "list latest project workflow activations",
                    ),
                    ("wake-show", "show one durable workflow manual wake"),
                    ("wake-list", "list durable workflow manual wakes"),
                    (
                        "wake-ack",
                        "acknowledge one exact workflow manual wake",
                    ),
                    (
                        "wake-transition",
                        "record explicit delivery, expiry, or escalation for one wake",
                    ),
                    (
                        "wake-availability",
                        "record recipient availability separately from "
                        "wake acknowledgement",
                    ),
                    (
                        "config-create",
                        "create a versioned workflow configuration",
                    ),
                    (
                        "config-revise",
                        "append an immutable configuration revision",
                    ),
                    (
                        "config-show",
                        "show one workflow configuration revision",
                    ),
                    ("config-list", "list latest workflow configurations"),
                    ("start", "start one exact pinned workflow execution"),
                    ("show", "show one workflow execution and event stream"),
                    ("list", "list bounded workflow executions"),
                    ("cancel", "cancel one active workflow execution"),
                    ("ruling-show", "show one durable workflow ruling"),
                    ("ruling-resolve", "resolve one durable workflow ruling"),
                    (
                        "provider-intent",
                        "bind project-local publication and change metadata "
                        "to a workflow",
                    ),
                    (
                        "provider-target",
                        "bind a provider resource to a pre-policy workflow",
                    ),
                    (
                        "manual-plan",
                        "issue the workflow's exact manual landing plan",
                    ),
                    (
                        "closeout-declare",
                        "declare owner-authored closeout and bounded follow-up "
                        "obligations",
                    ),
                    (
                        "obligation-show",
                        "show one workflow closeout obligation",
                    ),
                    (
                        "obligation-list",
                        "list workflow closeout obligations",
                    ),
                    (
                        "obligation-resolve",
                        "resolve one workflow closeout obligation",
                    ),
                ),
            ),
            ("discovery",): (
                "discovery_command",
                True,
                (
                    (
                        "config-create",
                        "create a versioned Discovery configuration",
                    ),
                    (
                        "config-revise",
                        "append an immutable Discovery configuration revision",
                    ),
                    (
                        "config-show",
                        "show one Discovery configuration revision",
                    ),
                    ("config-list", "list latest Discovery configurations"),
                    ("start", "start one exact pinned Discovery execution"),
                    ("show", "show one Discovery execution and event stream"),
                    ("list", "list bounded Discovery executions"),
                    ("cancel", "cancel one active Discovery execution"),
                ),
            ),
            ("advisory",): (
                "advisory_command",
                True,
                (
                    (
                        "config-create",
                        "create a versioned advisory configuration",
                    ),
                    (
                        "config-revise",
                        "append an immutable advisory configuration revision",
                    ),
                    (
                        "config-show",
                        "show one advisory configuration revision",
                    ),
                    ("config-list", "list latest advisory configurations"),
                    ("start", "start one exact-candidate advisory review"),
                    ("show", "show one advisory execution and event stream"),
                    ("list", "list bounded advisory executions"),
                    ("cancel", "cancel one active advisory execution"),
                ),
            ),
            ("provider",): (
                "provider_command",
                True,
                (
                    ("connector-add", "add a connector-bound provider grant"),
                    ("show", "show provider policy and lifecycle metadata"),
                    ("revoke", "revoke a provider grant"),
                ),
            ),
            ("inference-connector",): (
                "inference_connector_command",
                True,
                (
                    ("register", "register immutable connector authority"),
                    (
                        "show",
                        "show connector authority and lifecycle metadata",
                    ),
                    ("list", "list connector authority and lifecycle metadata"),
                    ("revoke", "revoke an inference connector"),
                ),
            ),
            ("service-sidecar",): (
                "service_sidecar_command",
                True,
                (
                    (
                        "register",
                        "register immutable service-sidecar authority",
                    ),
                    (
                        "show",
                        "show service-sidecar authority and lifecycle metadata",
                    ),
                    (
                        "list",
                        "list service-sidecar authority and lifecycle metadata",
                    ),
                    ("revoke", "revoke a service sidecar"),
                    (
                        "operation-create",
                        "create one exact durable service operation",
                    ),
                    ("operation-show", "show one durable service operation"),
                    (
                        "operation-list",
                        "list recent durable service operations",
                    ),
                    (
                        "operation-execute",
                        "invoke one authorized service operation",
                    ),
                    (
                        "operation-reconcile",
                        "reconcile one uncertain service operation",
                    ),
                    (
                        "execution-submit-create",
                        "derive one exact remote execution submission",
                    ),
                    (
                        "execution-followup-create",
                        "derive inspect, cancel, or collect from a submission",
                    ),
                ),
            ),
            ("capability",): (
                "capability_command",
                True,
                (
                    ("bind", "bind one project capability to a controller"),
                    ("show", "show one project capability binding"),
                    ("list", "list project capability bindings"),
                    ("unbind", "disable one project capability binding"),
                ),
            ),
            ("work-item",): (
                "work_item_command",
                True,
                (
                    ("import", "create or update a normalized work item"),
                    (
                        "import-operation",
                        "import one completed provider work read",
                    ),
                    ("show", "show work-item lifecycle metadata"),
                    ("complete", "seal completed work memory"),
                    ("reopen", "start a fresh work-memory generation"),
                ),
            ),
            ("interaction",): (
                "interaction_command",
                True,
                (("answer", "bind one explicit Krab response item"),),
            ),
            ("run",): (
                "run_command",
                True,
                (
                    ("create", "create a pinned run record"),
                    ("cancel", "request stop for a queued or active run"),
                    (
                        "retry",
                        "create an audited successor with the same pinned profile",
                    ),
                    (
                        "reassign",
                        "create an audited successor for another profile",
                    ),
                    ("show", "show a run and its event stream"),
                    (
                        "execute",
                        "execute one queued run in its pinned sandbox",
                    ),
                    (
                        "reconcile",
                        "clean and fail runs interrupted by an orchestrator restart",
                    ),
                ),
            ),
            ("supervisor",): (
                "supervisor_command",
                True,
                (("run", "advance opted-in work until stopped"),),
            ),
            ("result",): (
                "result_command",
                True,
                (
                    ("show", "verify and show one retained attempt result"),
                    (
                        "apply",
                        "apply one retained result after conflict preflight",
                    ),
                ),
            ),
            ("candidate",): (
                "candidate_command",
                True,
                (
                    ("create", "materialize one retained result as a candidate"),
                    ("show", "verify and show one trusted candidate"),
                    (
                        "list",
                        "list recent durable candidates without reading Git objects",
                    ),
                ),
            ),
            ("gate",): (
                "gate_command",
                True,
                (
                    ("policy-create", "pin a gate policy to one exact candidate"),
                    ("policy-show", "show one immutable gate policy"),
                    ("policy-list", "list recent immutable gate policies"),
                    (
                        "review-create",
                        "create a candidate-backed independent review run",
                    ),
                    ("review-record", "record independent-review evidence"),
                    (
                        "maintainer-record",
                        "record an authorized product disposition for an exact "
                        "candidate",
                    ),
                    (
                        "maintainer-list",
                        "list append-only maintainer dispositions",
                    ),
                    (
                        "changes-create",
                        "return a changes-requested candidate and feedback to a "
                        "developer run",
                    ),
                    ("validate", "run one pinned local validation gate"),
                    ("evidence-list", "list append-only gate evidence"),
                    ("readiness", "derive current exact-input readiness"),
                ),
            ),
            ("integration",): (
                "integration_command",
                True,
                (
                    (
                        "dependency-add",
                        "add a hard work-item landing dependency",
                    ),
                    (
                        "dependency-remove",
                        "remove a hard landing dependency",
                    ),
                    (
                        "dependency-list",
                        "list durable work-item landing dependencies",
                    ),
                    ("enqueue", "queue one gate policy for its integration ref"),
                    (
                        "show",
                        "show one integration queue item and its event stream",
                    ),
                    ("list", "list durable integration queue items"),
                    (
                        "refold",
                        "replay an original result onto the current integration base",
                    ),
                    (
                        "activate",
                        "bind a fresh folded policy and return the item to queue",
                    ),
                    (
                        "claim",
                        "lease one ready item on its serialized ref lane",
                    ),
                    (
                        "release",
                        "release a claimed item before authority is issued",
                    ),
                    (
                        "cancel",
                        "cancel an item before landing authority is issued",
                    ),
                    ("plan", "issue an exact argv-only manual landing plan"),
                    ("plan-show", "show one issued plan without its raw nonce"),
                    (
                        "plan-reissue",
                        "replace a lost plan nonce without releasing its lane",
                    ),
                    (
                        "receipt",
                        "record one nonce-bound landed or not-landed outcome",
                    ),
                    (
                        "provider-issue",
                        "issue exact landing authority to the bound provider",
                    ),
                    (
                        "provider-show",
                        "show one provider landing and its service operation",
                    ),
                    (
                        "provider-execute",
                        "execute and settle one provider landing",
                    ),
                    (
                        "provider-settle",
                        "settle one externally completed provider landing",
                    ),
                ),
            ),
        }

        actual: dict[
            tuple[str, ...], tuple[str, bool, tuple[tuple[str, str | None], ...]]
        ] = {}
        required_options: dict[tuple[str, ...], tuple[str, ...]] = {}
        choices: dict[tuple[tuple[str, ...], str], tuple[str, ...]] = {}

        def collect(
            current: argparse.ArgumentParser, path: tuple[str, ...] = ()
        ) -> None:
            required = tuple(
                action.option_strings[0]
                for action in current._actions
                if action.required and action.option_strings
            )
            if required:
                required_options[path] = required
            for parser_action in current._actions:
                if (
                    not isinstance(parser_action, argparse._SubParsersAction)
                    and parser_action.choices is not None
                ):
                    choices[(path, parser_action.dest)] = tuple(parser_action.choices)
            subparsers = [
                action
                for action in current._actions
                if isinstance(action, argparse._SubParsersAction)
            ]
            if not subparsers:
                return
            self.assertEqual(len(subparsers), 1)
            action = subparsers[0]
            help_by_name = {
                choice.dest: choice.help for choice in action._choices_actions
            }
            actual[path] = (
                action.dest,
                action.required,
                tuple((name, help_by_name[name]) for name in action.choices),
            )
            for name, child in action.choices.items():
                collect(child, (*path, name))

        collect(parser)
        self.assertEqual(actual, expected)
        self.assertEqual(
            required_options,
            {
                ("krab", "instance-add"): ("--url",),
                ("worker-storage", "pool-add"): (
                    "--backend",
                    "--capacity-bytes",
                    "--capacity-inodes",
                    "--created-by",
                ),
                ("worker-storage", "pool-revoke"): (
                    "--expected-version",
                    "--revoked-by",
                ),
                ("krab", "instance-contract"): (
                    "--schema-contract",
                    "--expected-version",
                ),
                ("krab", "identity-add"): ("--token-file",),
                ("krab", "activity"): ("--as-user",),
                ("krab", "projects"): ("--as-user",),
                ("krab", "sessions"): ("--as-user",),
                ("krab", "claims"): ("--as-user", "--kind"),
                ("krab", "claim-submit"): (
                    "--as-user",
                    "--kind",
                    "--session",
                    "--to",
                    "--expected-version",
                    "--body-file",
                    "--idempotency-key",
                ),
                ("krab", "claim-review"): (
                    "--as-user",
                    "--kind",
                    "--session",
                    "--expected-version",
                    "--body-file",
                    "--idempotency-key",
                ),
                ("krab", "session-create"): (
                    "--as-user",
                    "--label",
                    "--participant",
                    "--idempotency-key",
                ),
                ("krab", "session-close"): ("--as-user", "--idempotency-key"),
                ("krab", "inbox"): ("--as-user",),
                ("krab", "inbox-ack"): (
                    "--as-user",
                    "--through",
                    "--idempotency-key",
                ),
                ("krab", "send"): (
                    "--as-user",
                    "--to",
                    "--title",
                    "--body-file",
                    "--idempotency-key",
                ),
                ("krab", "item-show"): ("--as-user",),
                ("krab", "item-status"): (
                    "--as-user",
                    "--status",
                    "--expected-version",
                    "--idempotency-key",
                ),
                ("project", "add"): (
                    "--instance",
                    "--as-user",
                    "--name",
                    "--context",
                    "--created-by",
                ),
                ("project", "revise"): ("--context", "--created-by"),
                ("profile", "add"): (
                    "--instance",
                    "--krab-user",
                    "--spec",
                    "--created-by",
                ),
                ("profile", "revise"): (
                    "--instance",
                    "--krab-user",
                    "--spec",
                    "--created-by",
                ),
                ("workflow", "policy-create"): ("--spec", "--created-by"),
                ("workflow", "policy-revise"): ("--spec", "--created-by"),
                ("workflow", "activation-create"): (
                    "--project",
                    "--policy",
                    "--expected-policy-version",
                    "--spec",
                    "--acknowledged-by",
                ),
                ("workflow", "activation-revise"): (
                    "--project",
                    "--policy",
                    "--expected-policy-version",
                    "--spec",
                    "--acknowledged-by",
                ),
                ("workflow", "activation-show"): ("--project",),
                ("workflow", "wake-ack"): (
                    "--expected-version",
                    "--acknowledged-by",
                ),
                ("workflow", "wake-transition"): (
                    "--state",
                    "--expected-version",
                    "--actor",
                ),
                ("workflow", "wake-availability"): (
                    "--state",
                    "--expected-version",
                    "--observed-by",
                    "--idempotency-key",
                ),
                ("workflow", "closeout-declare"): (
                    "--expected-version",
                    "--spec",
                    "--declared-by",
                ),
                ("workflow", "obligation-resolve"): (
                    "--expected-version",
                    "--resolution-file",
                    "--resolved-by",
                ),
                ("workflow", "config-create"): (
                    "--project",
                    "--producer",
                    "--reviewer",
                    "--spec",
                    "--created-by",
                ),
                ("workflow", "config-revise"): (
                    "--project",
                    "--producer",
                    "--reviewer",
                    "--spec",
                    "--created-by",
                ),
                ("workflow", "config-show"): ("--project",),
                ("workflow", "start"): (
                    "--project",
                    "--work-item",
                    "--source-revision",
                    "--expected-configuration-version",
                    "--expected-context-version",
                    "--expected-work-item-version",
                    "--expected-thread-generation",
                    "--expected-thread-version",
                    "--idempotency-key",
                    "--requested-by",
                ),
                ("workflow", "cancel"): (
                    "--expected-version",
                    "--cancelled-by",
                    "--reason",
                ),
                ("workflow", "ruling-resolve"): (
                    "--expected-version",
                    "--decision",
                    "--resolved-by",
                ),
                ("workflow", "provider-intent"): (
                    "--expected-version",
                    "--head-ref",
                    "--title",
                    "--body-file",
                    "--configured-by",
                ),
                ("workflow", "provider-target"): (
                    "--expected-version",
                    "--resource-id",
                    "--merge-method",
                    "--configured-by",
                ),
                ("workflow", "manual-plan"): (
                    "--expected-version",
                    "--issued-by",
                ),
                ("discovery", "config-create"): (
                    "--project",
                    "--investigator",
                    "--coordinator",
                    "--spec",
                    "--created-by",
                ),
                ("discovery", "config-revise"): (
                    "--project",
                    "--investigator",
                    "--coordinator",
                    "--spec",
                    "--created-by",
                ),
                ("discovery", "config-show"): ("--project",),
                ("discovery", "start"): (
                    "--project",
                    "--work-item",
                    "--source-revision",
                    "--expected-configuration-version",
                    "--expected-context-version",
                    "--expected-work-item-version",
                    "--expected-thread-generation",
                    "--expected-thread-version",
                    "--krab-session",
                    "--idempotency-key",
                    "--requested-by",
                ),
                ("discovery", "cancel"): (
                    "--expected-version",
                    "--cancelled-by",
                    "--reason",
                ),
                ("advisory", "config-create"): (
                    "--project",
                    "--reviewer-one",
                    "--reviewer-two",
                    "--reviewer-three",
                    "--coordinator",
                    "--spec",
                    "--created-by",
                ),
                ("advisory", "config-revise"): (
                    "--project",
                    "--reviewer-one",
                    "--reviewer-two",
                    "--reviewer-three",
                    "--coordinator",
                    "--spec",
                    "--created-by",
                ),
                ("advisory", "config-show"): ("--project",),
                ("advisory", "start"): (
                    "--project",
                    "--candidate",
                    "--expected-configuration-version",
                    "--expected-context-version",
                    "--expected-work-item-version",
                    "--expected-thread-generation",
                    "--expected-thread-version",
                    "--idempotency-key",
                    "--requested-by",
                ),
                ("advisory", "cancel"): (
                    "--expected-version",
                    "--cancelled-by",
                    "--reason",
                ),
                ("inference-connector", "register"): (
                    "--spec",
                    "--created-by",
                ),
                ("inference-connector", "revoke"): (
                    "--expected-version",
                    "--revoked-by",
                ),
                ("service-sidecar", "register"): (
                    "--spec",
                    "--created-by",
                ),
                ("service-sidecar", "revoke"): (
                    "--expected-version",
                    "--revoked-by",
                ),
                ("service-sidecar", "operation-create"): (
                    "--request",
                    "--created-by",
                ),
                ("service-sidecar", "operation-execute"): (
                    "--owner",
                    "--expected-version",
                ),
                ("service-sidecar", "operation-reconcile"): (
                    "--owner",
                    "--expected-version",
                ),
                ("service-sidecar", "execution-submit-create"): (
                    "--project",
                    "--candidate",
                    "--recipe-id",
                    "--recipe-sha256",
                    "--image-id",
                    "--request-key",
                    "--created-by",
                ),
                ("service-sidecar", "execution-followup-create"): (
                    "--action",
                    "--request-key",
                    "--created-by",
                ),
                ("capability", "bind"): (
                    "--version",
                    "--sidecar",
                    "--mapping",
                    "--bound-by",
                ),
                ("capability", "unbind"): (
                    "--expected-version",
                    "--unbound-by",
                ),
                ("provider", "connector-add"): (
                    "--policy",
                    "--created-by",
                ),
                ("provider", "revoke"): (
                    "--expected-version",
                    "--revoked-by",
                ),
                ("work-item", "import"): ("--project", "--imported-by"),
                ("work-item", "import-operation"): (
                    "--project",
                    "--imported-by",
                ),
                ("work-item", "complete"): (
                    "--expected-thread-version",
                    "--completed-by",
                ),
                ("work-item", "reopen"): (
                    "--expected-thread-version",
                    "--reopened-by",
                ),
                ("interaction", "answer"): (
                    "--response-item",
                    "--expected-version",
                ),
                ("run", "create"): (
                    "--project",
                    "--profile",
                    "--work-item",
                    "--requested-by",
                ),
                ("run", "cancel"): (
                    "--expected-version",
                    "--requested-by",
                    "--reason",
                ),
                ("run", "retry"): ("--expected-version", "--requested-by"),
                ("run", "reassign"): (
                    "--profile",
                    "--expected-version",
                    "--requested-by",
                ),
                ("result", "apply"): ("--repository",),
                ("candidate", "create"): ("--created-by",),
                ("gate", "policy-create"): ("--policy", "--created-by"),
                ("gate", "review-create"): (
                    "--profile",
                    "--requested-by",
                    "--expected-policy-revision",
                ),
                ("gate", "review-record"): (
                    "--reviewer-attempt",
                    "--outcome",
                    "--recorded-by",
                    "--expected-policy-revision",
                ),
                ("gate", "maintainer-record"): (
                    "--review",
                    "--recorded-by",
                    "--expected-policy-revision",
                ),
                ("gate", "changes-create"): (
                    "--profile",
                    "--requested-by",
                    "--expected-policy-revision",
                ),
                ("gate", "validate"): (
                    "--recorded-by",
                    "--expected-policy-revision",
                ),
                ("integration", "dependency-add"): ("--created-by",),
                ("integration", "dependency-remove"): (
                    "--expected-version",
                    "--removed-by",
                ),
                ("integration", "enqueue"): ("--created-by",),
                ("integration", "refold"): (
                    "--expected-version",
                    "--created-by",
                ),
                ("integration", "activate"): (
                    "--fold",
                    "--policy",
                    "--expected-version",
                    "--actor",
                ),
                ("integration", "claim"): (
                    "--owner",
                    "--expected-version",
                ),
                ("integration", "release"): (
                    "--owner",
                    "--expected-version",
                ),
                ("integration", "cancel"): (
                    "--expected-version",
                    "--cancelled-by",
                ),
                ("integration", "plan"): (
                    "--owner",
                    "--expected-version",
                    "--issued-by",
                ),
                ("integration", "plan-reissue"): (
                    "--expected-generation",
                    "--reissued-by",
                ),
                ("integration", "receipt"): ("--document", "--recorded-by"),
                ("integration", "provider-issue"): (
                    "--owner",
                    "--expected-version",
                    "--resource-id",
                    "--merge-method",
                    "--issued-by",
                ),
                ("integration", "provider-execute"): (
                    "--owner",
                    "--settled-by",
                ),
                ("integration", "provider-settle"): ("--settled-by",),
            },
        )
        self.assertEqual(
            choices,
            {
                (("worker-storage", "pool-add"), "backend"): ("docker_tmpfs_v1",),
                (("krab", "instance-add"), "schema_contract"): (7, 8, 9),
                (("krab", "instance-contract"), "schema_contract"): (7, 8, 9),
                (("krab", "claims"), "kind"): ("issue", "pull_request"),
                (("krab", "claims"), "status"): (
                    "available",
                    "claimed",
                    "active",
                    "held",
                    "under_review",
                    "done",
                ),
                (("krab", "claim-submit"), "kind"): (
                    "issue",
                    "pull_request",
                ),
                (("krab", "claim-review"), "kind"): (
                    "issue",
                    "pull_request",
                ),
                (("krab", "claim-review"), "action"): (
                    "changes_requested",
                    "approved",
                ),
                (("krab", "send"), "completion_policy"): (
                    "workflow",
                    "receipt",
                ),
                (("krab", "item-status"), "status"): (
                    "open.pending",
                    "open.in_progress",
                    "open.under_review",
                    "open.needs_changes",
                    "open.approved",
                    "closed.approved",
                    "closed.rejected",
                    "closed.handled",
                ),
                (("supervisor", "run"), "log_level"): (
                    "DEBUG",
                    "INFO",
                    "WARNING",
                    "ERROR",
                    "CRITICAL",
                ),
                (("gate", "review-record"), "outcome"): ("passed", "failed"),
                (("service-sidecar", "execution-followup-create"), "action"): (
                    "inspect",
                    "cancel",
                    "collect",
                ),
                (("workflow", "list"), "state"): (
                    "active",
                    "cancelled",
                    "completed",
                ),
                (("workflow", "wake-transition"), "state"): (
                    "delivered",
                    "expired",
                    "escalated",
                ),
                (("workflow", "wake-availability"), "state"): (
                    "available",
                    "unavailable_until",
                    "blocked_on",
                ),
                (("discovery", "list"), "state"): (
                    "active",
                    "cancelled",
                    "completed",
                    "failed",
                ),
                (("advisory", "list"), "state"): (
                    "active",
                    "cancelled",
                    "completed",
                    "failed",
                ),
                (("workflow", "ruling-resolve"), "decision"): (
                    "continue",
                    "cancel",
                ),
                (("workflow", "provider-target"), "merge_method"): (
                    "merge",
                    "rebase",
                    "squash",
                ),
                (("integration", "provider-issue"), "merge_method"): (
                    "merge",
                    "rebase",
                    "squash",
                ),
            },
        )

    def test_init_user_and_status(self) -> None:
        status, initialized, _ = self.invoke("init")
        self.assertEqual(status, 0)
        self.assertEqual(initialized["schema_version"], SCHEMA_VERSION)
        status, user, _ = self.invoke(
            "user", "add", "operator", "--display-name", "Local Operator"
        )
        self.assertEqual(status, 0)
        self.assertEqual(user["handle"], "operator")
        status, state, _ = self.invoke("status")
        self.assertEqual(status, 0)
        self.assertEqual(state["counts"]["users"], 1)
        status, room, _ = self.invoke("control-room", "show", "--history-limit", "0")
        self.assertEqual(status, 0)
        self.assertEqual(room["summary"]["users"], 1)
        self.assertEqual(room["snapshot"]["history_limit"], 0)

    def test_backup_create_verify_and_restore_are_available_through_cli(self) -> None:
        self.invoke("init")
        backup_temporary = tempfile.TemporaryDirectory()
        self.addCleanup(backup_temporary.cleanup)
        backup_root = Path(backup_temporary.name)
        backup = backup_root / "state-1"
        restored_state = backup_root / "restored-state"

        status, created, _ = self.invoke("backup", "create", str(backup))
        self.assertEqual(status, 0)
        self.assertEqual(created["schema_version"], 1)
        self.assertTrue((backup / "control-plane.db").is_file())

        status, verified, _ = self.invoke("backup", "verify", str(backup))
        self.assertEqual(status, 0)
        self.assertEqual(verified, created)

        status, restored, _ = self.invoke(
            "backup", "restore", str(backup), str(restored_state)
        )
        self.assertEqual(status, 0)
        self.assertEqual(restored["state_directory"], str(restored_state))
        self.assertEqual(
            Database(restored_state / "control-plane.db").status()["schema_version"],
            SCHEMA_VERSION,
        )

    def test_error_is_structured_and_nonzero(self) -> None:
        self.invoke("init")
        status, error, stderr = self.invoke("user", "add", "x")
        self.assertEqual(status, 2)
        self.assertIn("error", error)
        self.assertIn("ValidationError", stderr)

    def test_boundary_exceptions_are_structured_without_a_traceback(self) -> None:
        self.invoke("init")
        cases = (
            (GatewayError("safe gateway failure"), "safe gateway failure"),
            (WorkerTransportError("safe transport failure"), "safe transport failure"),
            (
                InferenceConnectorError("safe connector failure"),
                "safe connector failure",
            ),
            (sqlite3.DatabaseError("PRIVATE SQL DETAIL"), "database operation failed"),
            (
                UnicodeDecodeError("utf-8", b"\xff", 0, 1, "PRIVATE BYTE DETAIL"),
                "text decoding failed",
            ),
        )
        for error, public_message in cases:
            with (
                self.subTest(error=type(error).__name__),
                mock.patch("magic_glass_box.cli._dispatch", side_effect=error),
            ):
                status, payload, stderr = self.invoke("status")
                self.assertEqual(status, 2)
                self.assertEqual(payload["error"]["message"], public_message)
                self.assertNotIn("Traceback", stderr)
                self.assertNotIn("PRIVATE", stderr)

    def test_all_administrative_routes_dispatch(self) -> None:
        context = Path(self.temporary.name) / "context.json"
        context.write_text('{"purpose":"Build Magic Glass Box"}', encoding="utf-8")
        message_body = Path(self.temporary.name) / "message.txt"
        message_body.write_text("Private coordinator message", encoding="utf-8")
        review_note = Path(self.temporary.name) / "review-note.txt"
        review_note.write_text("Please address the findings.", encoding="utf-8")
        spec = Path(self.temporary.name) / "profile.json"
        spec.write_text(
            '{"image":"agent@sha256:abc","command":["agent"]}',
            encoding="utf-8",
        )
        work_item = Path(self.temporary.name) / "work-item.json"
        work_item.write_text(
            json.dumps(
                {
                    "schema_version": 1,
                    "source": "github",
                    "external_id": "psyberone/magic-glass-box#42",
                    "source_updated_at": "2026-10-09T12:00:00Z",
                    "title": "Import work items",
                    "brief": "Add a forge-neutral upsert boundary.",
                }
            ),
            encoding="utf-8",
        )
        supervision_policy = Path(self.temporary.name) / "supervision.json"
        supervision_policy.write_text(
            json.dumps(
                {
                    "schema_version": 1,
                    "auto_execute": True,
                    "retry_backoff_seconds": [5, 30, 300],
                    "interaction_escalation_seconds": [1800, 7200],
                    "attempt_idle_escalation_seconds": [1800],
                    "attempt_lease_expired_escalation_seconds": [0],
                    "other_attention_escalation_seconds": [3600],
                }
            ),
            encoding="utf-8",
        )
        parsed_supervision_policy = SupervisionPolicy.from_mapping(
            json.loads(supervision_policy.read_text(encoding="utf-8"))
        )
        fake = FakeControlPlane()
        cases: tuple[
            tuple[
                str,
                list[str],
                tuple[str, dict[str, object]],
                dict[str, object],
            ],
            ...,
        ] = (
            ("status", ["status"], ("status", {}), {"operation": "status"}),
            (
                "worker-storage.pool-add",
                [
                    "worker-storage",
                    "pool-add",
                    "local-tmpfs",
                    "--backend",
                    "docker_tmpfs_v1",
                    "--capacity-bytes",
                    str(512 * 1024 * 1024),
                    "--capacity-inodes",
                    "32768",
                    "--created-by",
                    "operator",
                ],
                (
                    "worker-storage.pool-add",
                    {
                        "name": "local-tmpfs",
                        "backend": "docker_tmpfs_v1",
                        "capacity_bytes": 512 * 1024 * 1024,
                        "capacity_inodes": 32768,
                        "created_by_handle": "operator",
                    },
                ),
                {"operation": "worker-storage.pool-add"},
            ),
            (
                "worker-storage.pool-revoke",
                [
                    "worker-storage",
                    "pool-revoke",
                    "local-tmpfs",
                    "--expected-version",
                    "1",
                    "--revoked-by",
                    "operator",
                ],
                (
                    "worker-storage.pool-revoke",
                    {
                        "name": "local-tmpfs",
                        "expected_version": 1,
                        "revoked_by_handle": "operator",
                    },
                ),
                {"operation": "worker-storage.pool-revoke"},
            ),
            (
                "control-room.show",
                [
                    "control-room",
                    "show",
                    "--history-limit",
                    "17",
                    "--refresh-krab",
                ],
                (
                    "control-room.show",
                    {"history_limit": 17, "refresh_krab": True},
                ),
                {"operation": "control-room.show"},
            ),
            (
                "krab.instance-add",
                ["krab", "instance-add", "local", "--url", "http://localhost:8765"],
                (
                    "krab.instance-add",
                    {
                        "name": "local",
                        "url": "http://localhost:8765",
                        "schema_contract": 7,
                    },
                ),
                {"operation": "krab.instance-add"},
            ),
            (
                "krab.instance-contract",
                [
                    "krab",
                    "instance-contract",
                    "local",
                    "--schema-contract",
                    "8",
                    "--expected-version",
                    "1",
                ],
                (
                    "krab.instance-contract",
                    {
                        "instance": "local",
                        "schema_contract": 8,
                        "expected_version": 1,
                    },
                ),
                {"operation": "krab.instance-contract"},
            ),
            (
                "krab.identity-add",
                [
                    "krab",
                    "identity-add",
                    "local",
                    "--token-file",
                    "/private/token",
                    "--local-user",
                    "operator",
                ],
                (
                    "krab.identity-add",
                    {
                        "instance_name": "local",
                        "credential_path": Path("/private/token"),
                        "local_user_handle": "operator",
                    },
                ),
                {"operation": "krab.identity-add"},
            ),
            (
                "krab.activity",
                [
                    "krab",
                    "activity",
                    "local",
                    "box-project",
                    "--as-user",
                    "agent_one",
                    "--after",
                    "7",
                    "--limit",
                    "23",
                    "--wait",
                    "9",
                ],
                (
                    "krab.activity",
                    {
                        "instance_name": "local",
                        "krab_handle": "agent_one",
                        "project_key": "box-project",
                        "after": 7,
                        "limit": 23,
                        "wait": 9,
                    },
                ),
                {
                    "after": 0,
                    "events": [],
                    "next_cursor": 0,
                    "project_key": "box-project",
                },
            ),
            (
                "krab.projects",
                ["krab", "projects", "local", "--as-user", "agent_one"],
                (
                    "krab.projects",
                    {"instance_name": "local", "krab_handle": "agent_one"},
                ),
                {"projects": [{"project_key": "box-project", "role": "coordinator"}]},
            ),
            (
                "krab.sessions",
                [
                    "krab",
                    "sessions",
                    "local",
                    "box-project",
                    "--as-user",
                    "agent_one",
                ],
                (
                    "krab.sessions",
                    {
                        "instance_name": "local",
                        "krab_handle": "agent_one",
                        "project_key": "box-project",
                    },
                ),
                {"sessions": [{"session_id": "ses_" + "1" * 32}]},
            ),
            (
                "krab.claims",
                [
                    "krab",
                    "claims",
                    "local",
                    "box-project",
                    "--as-user",
                    "agent_one",
                    "--kind",
                    "issue",
                    "--external-id",
                    "owner/repository#42",
                ],
                (
                    "krab.claims",
                    {
                        "instance_name": "local",
                        "krab_handle": "agent_one",
                        "project_key": "box-project",
                        "kind": "issue",
                        "status": None,
                        "assignee": None,
                        "external_id": "owner/repository#42",
                    },
                ),
                {"project_key": "box-project", "kind": "issue", "claims": []},
            ),
            (
                "krab.claim-submit",
                [
                    "krab",
                    "claim-submit",
                    "local",
                    "box-project",
                    "clm_" + "3" * 32,
                    "--as-user",
                    "agent_one",
                    "--kind",
                    "issue",
                    "--session",
                    "ses_" + "1" * 32,
                    "--to",
                    "agent_two",
                    "--expected-version",
                    "3",
                    "--body-file",
                    str(message_body),
                    "--idempotency-key",
                    "mgb.claim-submit:1234",
                ],
                (
                    "krab.claim-submit",
                    {
                        "instance_name": "local",
                        "krab_handle": "agent_one",
                        "project_key": "box-project",
                        "claim_id": "clm_" + "3" * 32,
                        "kind": "issue",
                        "session_id": "ses_" + "1" * 32,
                        "recipient_handle": "agent_two",
                        "expected_version": 3,
                        "body": "Private coordinator message",
                        "idempotency_key": "mgb.claim-submit:1234",
                    },
                ),
                {"operation": "krab.claim-submit"},
            ),
            (
                "krab.claim-review",
                [
                    "krab",
                    "claim-review",
                    "local",
                    "box-project",
                    "clm_" + "3" * 32,
                    "changes_requested",
                    "--as-user",
                    "agent_one",
                    "--kind",
                    "issue",
                    "--session",
                    "ses_" + "1" * 32,
                    "--expected-version",
                    "4",
                    "--body-file",
                    str(review_note),
                    "--idempotency-key",
                    "mgb.claim-review:1234",
                ],
                (
                    "krab.claim-review",
                    {
                        "instance_name": "local",
                        "krab_handle": "agent_one",
                        "project_key": "box-project",
                        "claim_id": "clm_" + "3" * 32,
                        "kind": "issue",
                        "session_id": "ses_" + "1" * 32,
                        "action": "changes_requested",
                        "expected_version": 4,
                        "body": "Please address the findings.",
                        "idempotency_key": "mgb.claim-review:1234",
                    },
                ),
                {"operation": "krab.claim-review"},
            ),
            (
                "krab.session-create",
                [
                    "krab",
                    "session-create",
                    "local",
                    "box-project",
                    "--as-user",
                    "agent_one",
                    "--label",
                    "Review room",
                    "--participant",
                    "agent_one",
                    "--participant",
                    "agent_two",
                    "--idempotency-key",
                    "mgb.session:1234",
                ],
                (
                    "krab.session-create",
                    {
                        "instance_name": "local",
                        "krab_handle": "agent_one",
                        "project_key": "box-project",
                        "label": "Review room",
                        "participant_handles": ("agent_one", "agent_two"),
                        "idempotency_key": "mgb.session:1234",
                    },
                ),
                {"operation": "krab.session-create"},
            ),
            (
                "krab.session-close",
                [
                    "krab",
                    "session-close",
                    "local",
                    "box-project",
                    "ses_" + "1" * 32,
                    "--as-user",
                    "agent_one",
                    "--idempotency-key",
                    "mgb.session:close-1234",
                ],
                (
                    "krab.session-close",
                    {
                        "instance_name": "local",
                        "krab_handle": "agent_one",
                        "project_key": "box-project",
                        "session_id": "ses_" + "1" * 32,
                        "idempotency_key": "mgb.session:close-1234",
                    },
                ),
                {"operation": "krab.session-close"},
            ),
            (
                "krab.inbox",
                [
                    "krab",
                    "inbox",
                    "local",
                    "box-project",
                    "--as-user",
                    "agent_one",
                    "--unread",
                    "--limit",
                    "17",
                    "--wait",
                    "9",
                ],
                (
                    "krab.inbox",
                    {
                        "instance_name": "local",
                        "krab_handle": "agent_one",
                        "project_key": "box-project",
                        "after": None,
                        "unread": True,
                        "limit": 17,
                        "wait": 9,
                    },
                ),
                {"operation": "krab.inbox"},
            ),
            (
                "krab.inbox-ack",
                [
                    "krab",
                    "inbox-ack",
                    "local",
                    "box-project",
                    "--as-user",
                    "agent_one",
                    "--through",
                    "7",
                    "--idempotency-key",
                    "mgb.inbox:ack-1234",
                ],
                (
                    "krab.inbox-ack",
                    {
                        "instance_name": "local",
                        "krab_handle": "agent_one",
                        "project_key": "box-project",
                        "through": 7,
                        "idempotency_key": "mgb.inbox:ack-1234",
                    },
                ),
                {"operation": "krab.inbox-ack"},
            ),
            (
                "krab.send",
                [
                    "krab",
                    "send",
                    "local",
                    "box-project",
                    "ses_" + "1" * 32,
                    "--as-user",
                    "agent_one",
                    "--to",
                    "agent_two",
                    "--title",
                    "Review request",
                    "--body-file",
                    str(message_body),
                    "--completion-policy",
                    "receipt",
                    "--in-reply-to",
                    "itm_" + "2" * 32,
                    "--idempotency-key",
                    "mgb.item:send-1234",
                ],
                (
                    "krab.send",
                    {
                        "instance_name": "local",
                        "krab_handle": "agent_one",
                        "project_key": "box-project",
                        "session_id": "ses_" + "1" * 32,
                        "recipient_handle": "agent_two",
                        "title": "Review request",
                        "body": "Private coordinator message",
                        "claim_id": None,
                        "completion_policy": "receipt",
                        "in_reply_to_item_id": "itm_" + "2" * 32,
                        "idempotency_key": "mgb.item:send-1234",
                    },
                ),
                {"operation": "krab.send"},
            ),
            (
                "krab.item-show",
                [
                    "krab",
                    "item-show",
                    "local",
                    "box-project",
                    "ses_" + "1" * 32,
                    "itm_" + "2" * 32,
                    "--as-user",
                    "agent_one",
                ],
                (
                    "krab.item-show",
                    {
                        "instance_name": "local",
                        "krab_handle": "agent_one",
                        "project_key": "box-project",
                        "session_id": "ses_" + "1" * 32,
                        "item_id": "itm_" + "2" * 32,
                    },
                ),
                {"operation": "krab.item-show"},
            ),
            (
                "krab.item-status",
                [
                    "krab",
                    "item-status",
                    "local",
                    "box-project",
                    "ses_" + "1" * 32,
                    "itm_" + "2" * 32,
                    "--as-user",
                    "agent_one",
                    "--status",
                    "open.needs_changes",
                    "--expected-version",
                    "1",
                    "--note-file",
                    str(review_note),
                    "--idempotency-key",
                    "mgb.item:status-1234",
                ],
                (
                    "krab.item-status",
                    {
                        "instance_name": "local",
                        "krab_handle": "agent_one",
                        "project_key": "box-project",
                        "session_id": "ses_" + "1" * 32,
                        "item_id": "itm_" + "2" * 32,
                        "status": "open.needs_changes",
                        "expected_version": 1,
                        "note": "Please address the findings.",
                        "idempotency_key": "mgb.item:status-1234",
                    },
                ),
                {"operation": "krab.item-status"},
            ),
            (
                "project.add",
                [
                    "project",
                    "add",
                    "box-project",
                    "--instance",
                    "local",
                    "--as-user",
                    "agent_one",
                    "--name",
                    "Magic Glass Box",
                    "--context",
                    str(context),
                    "--created-by",
                    "operator",
                ],
                (
                    "project.add",
                    {
                        "instance_name": "local",
                        "krab_handle": "agent_one",
                        "project_key": "box-project",
                        "display_name": "Magic Glass Box",
                        "context": ProjectContext.from_mapping(
                            {"purpose": "Build Magic Glass Box"}
                        ),
                        "created_by_handle": "operator",
                    },
                ),
                {"operation": "project.add"},
            ),
            (
                "project.revise",
                [
                    "project",
                    "revise",
                    "box-project",
                    "--context",
                    str(context),
                    "--created-by",
                    "operator",
                ],
                (
                    "project.revise",
                    {
                        "project_key": "box-project",
                        "context": ProjectContext.from_mapping(
                            {"purpose": "Build Magic Glass Box"}
                        ),
                        "created_by_handle": "operator",
                    },
                ),
                {"operation": "project.revise"},
            ),
            (
                "profile.add",
                [
                    "profile",
                    "add",
                    "Worker",
                    "--instance",
                    "local",
                    "--krab-user",
                    "agent_one",
                    "--spec",
                    str(spec),
                    "--created-by",
                    "operator",
                ],
                (
                    "profile.add",
                    {
                        "name": "Worker",
                        "instance_name": "local",
                        "krab_handle": "agent_one",
                        "spec": AgentProfileSpec.from_mapping(
                            {"image": "agent@sha256:abc", "command": ["agent"]}
                        ),
                        "created_by_handle": "operator",
                    },
                ),
                {"operation": "profile.add"},
            ),
            (
                "profile.revise",
                [
                    "profile",
                    "revise",
                    "Worker",
                    "--instance",
                    "local",
                    "--krab-user",
                    "agent_one",
                    "--spec",
                    str(spec),
                    "--created-by",
                    "operator",
                ],
                (
                    "profile.revise",
                    {
                        "name": "Worker",
                        "instance_name": "local",
                        "krab_handle": "agent_one",
                        "spec": AgentProfileSpec.from_mapping(
                            {"image": "agent@sha256:abc", "command": ["agent"]}
                        ),
                        "created_by_handle": "operator",
                    },
                ),
                {"operation": "profile.revise"},
            ),
            (
                "provider.show",
                ["provider", "show", "openai-main"],
                ("provider.show", {"name": "openai-main"}),
                {"operation": "provider.show", "name": "openai-main"},
            ),
            (
                "provider.revoke",
                [
                    "provider",
                    "revoke",
                    "openai-main",
                    "--expected-version",
                    "1",
                    "--revoked-by",
                    "operator",
                ],
                (
                    "provider.revoke",
                    {
                        "name": "openai-main",
                        "expected_version": 1,
                        "revoked_by_handle": "operator",
                    },
                ),
                {"operation": "provider.revoke"},
            ),
            (
                "work-item.import",
                [
                    "work-item",
                    "import",
                    str(work_item),
                    "--project",
                    "box-project",
                    "--imported-by",
                    "operator",
                ],
                (
                    "work-item.import",
                    {
                        "project_key": "box-project",
                        "envelope": WorkItemEnvelope.from_mapping(
                            json.loads(work_item.read_text(encoding="utf-8"))
                        ),
                        "imported_by_handle": "operator",
                    },
                ),
                {"operation": "work-item.import"},
            ),
            (
                "work-item.show",
                ["work-item", "show", "wki_" + "6" * 32],
                (
                    "work-item.show",
                    {"work_item_id": "wki_" + "6" * 32},
                ),
                {"operation": "work-item.show"},
            ),
            (
                "work-item.import-operation",
                [
                    "work-item",
                    "import-operation",
                    "sop_" + "1" * 32,
                    "--project",
                    "box-project",
                    "--imported-by",
                    "operator",
                ],
                (
                    "work-item.import-operation",
                    {
                        "project_key": "box-project",
                        "operation_id": "sop_" + "1" * 32,
                        "imported_by_handle": "operator",
                    },
                ),
                {"operation": "work-item.import-operation"},
            ),
            (
                "work-item.complete",
                [
                    "work-item",
                    "complete",
                    "wki_" + "6" * 32,
                    "--expected-thread-version",
                    "4",
                    "--completed-by",
                    "operator",
                    "--reason",
                    "Acceptance checks passed.",
                ],
                (
                    "work-item.complete",
                    {
                        "work_item_id": "wki_" + "6" * 32,
                        "expected_thread_version": 4,
                        "completed_by_handle": "operator",
                        "reason": "Acceptance checks passed.",
                    },
                ),
                {"operation": "work-item.complete"},
            ),
            (
                "work-item.reopen",
                [
                    "work-item",
                    "reopen",
                    "wki_" + "6" * 32,
                    "--expected-thread-version",
                    "5",
                    "--reopened-by",
                    "operator",
                ],
                (
                    "work-item.reopen",
                    {
                        "work_item_id": "wki_" + "6" * 32,
                        "expected_thread_version": 5,
                        "reopened_by_handle": "operator",
                    },
                ),
                {"operation": "work-item.reopen"},
            ),
            (
                "run.create",
                [
                    "run",
                    "create",
                    "--project",
                    "box-project",
                    "--profile",
                    "Worker",
                    "--work-item",
                    "wki_" + "6" * 32,
                    "--requested-by",
                    "operator",
                    "--source-revision",
                    "abc123",
                    "--krab-session",
                    "ses_" + "4" * 32,
                    "--krab-claim",
                    "clm_" + "5" * 32,
                    "--supervision-policy",
                    str(supervision_policy),
                ],
                (
                    "run.create",
                    {
                        "project_key": "box-project",
                        "profile_name": "Worker",
                        "work_item_id": "wki_" + "6" * 32,
                        "requested_by_handle": "operator",
                        "source_revision": "abc123",
                        "krab_session_id": "ses_" + "4" * 32,
                        "krab_claim_id": "clm_" + "5" * 32,
                        "supervision_policy": parsed_supervision_policy,
                    },
                ),
                {"operation": "run.create"},
            ),
            (
                "run.show",
                ["run", "show", "run_123"],
                ("run.show", {"run_id": "run_123"}),
                {"operation": "run.show", "run_id": "run_123"},
            ),
            (
                "run.retry",
                [
                    "run",
                    "retry",
                    "run_123",
                    "--expected-version",
                    "4",
                    "--requested-by",
                    "operator",
                ],
                (
                    "run.retry",
                    {
                        "run_id": "run_123",
                        "expected_run_version": 4,
                        "requested_by_handle": "operator",
                    },
                ),
                {"operation": "run.retry"},
            ),
            (
                "run.reassign",
                [
                    "run",
                    "reassign",
                    "run_123",
                    "--profile",
                    "Reviewer",
                    "--expected-version",
                    "5",
                    "--requested-by",
                    "operator",
                ],
                (
                    "run.reassign",
                    {
                        "run_id": "run_123",
                        "profile_name": "Reviewer",
                        "expected_run_version": 5,
                        "requested_by_handle": "operator",
                    },
                ),
                {"operation": "run.reassign"},
            ),
        )
        for expected, arguments, expected_call, expected_result in cases:
            with self.subTest(expected=expected):
                stdout = io.StringIO()
                with (
                    mock.patch("magic_glass_box.cli.ControlPlane", return_value=fake),
                    redirect_stdout(stdout),
                ):
                    status = main(["--db", str(self.database), *arguments])
                self.assertEqual(status, 0)
                self.assertEqual(json.loads(stdout.getvalue()), expected_result)
                if expected in {"status", "run.show", "provider.show"}:
                    self.assertEqual(fake.database.calls[-1], expected_call)
                else:
                    self.assertEqual(fake.calls[-1], expected_call)

    def test_parser_contract_and_activity_defaults(self) -> None:
        parser = build_parser()
        self.assertEqual(parser.prog, "magic-glass-box")
        self.assertEqual(
            parser.description, "Magic Glass Box control-plane administration"
        )
        parsed = parser.parse_args(
            [
                "--db",
                str(self.database),
                "krab",
                "activity",
                "local",
                "box-project",
                "--as-user",
                "agent_one",
            ]
        )
        self.assertEqual(parsed.db, self.database)
        self.assertEqual(parsed.after, 0)
        self.assertEqual(parsed.limit, 50)
        self.assertEqual(parsed.wait, 0)
        self.assertEqual(parsed.krab_handle, "agent_one")

        inbox = parser.parse_args(
            [
                "krab",
                "inbox",
                "local",
                "box-project",
                "--as-user",
                "agent_one",
            ]
        )
        self.assertIsNone(inbox.after)
        self.assertFalse(inbox.unread)
        with redirect_stderr(io.StringIO()), self.assertRaises(SystemExit):
            parser.parse_args(
                [
                    "krab",
                    "inbox",
                    "local",
                    "box-project",
                    "--as-user",
                    "agent_one",
                    "--after",
                    "1",
                    "--unread",
                ]
            )

        with (
            redirect_stderr(io.StringIO()),
            self.assertRaises(SystemExit) as missing_importer,
        ):
            parser.parse_args(
                [
                    "work-item",
                    "import",
                    "work-item.json",
                    "--project",
                    "box-project",
                ]
            )
        self.assertEqual(missing_importer.exception.code, 2)

        timed = parser.parse_args(
            ["run", "execute", "run_" + "1" * 32, "--run-timeout", "12.5"]
        )
        self.assertEqual(timed.run_timeout, 12.5)
        default_timed = parser.parse_args(["run", "execute", "run_" + "1" * 32])
        self.assertEqual(default_timed.run_timeout, 21_600.0)
        candidate_timed = parser.parse_args(
            [
                "candidate",
                "create",
                "att_" + "1" * 32,
                "--created-by",
                "operator",
                "--operation-timeout",
                "12.5",
            ]
        )
        self.assertEqual(candidate_timed.candidate_timeout, 12.5)
        candidate_default = parser.parse_args(["candidate", "show", "cnd_" + "2" * 32])
        self.assertEqual(candidate_default.candidate_timeout, 60.0)
        help_output = io.StringIO()
        with redirect_stdout(help_output), self.assertRaises(SystemExit) as help_exit:
            parser.parse_args(["run", "execute", "run_" + "1" * 32, "--help"])
        self.assertEqual(help_exit.exception.code, 0)
        self.assertIn(
            "maximum agent runtime in seconds (default: 21600)",
            help_output.getvalue(),
        )
        room = parser.parse_args(["control-room", "show"])
        self.assertEqual(room.history_limit, 25)
        self.assertFalse(room.refresh_krab)
        served = parser.parse_args(["control-room", "serve"])
        self.assertEqual(served.host, "127.0.0.1")
        self.assertEqual(served.port, 8766)
        self.assertEqual(served.history_limit, 25)
        supervised = parser.parse_args(["supervisor", "run"])
        self.assertEqual(supervised.poll_interval, 2.0)
        self.assertEqual(supervised.max_workers, 4)
        self.assertEqual(supervised.action_lease_seconds, 60)
        self.assertEqual(supervised.run_timeout, 21_600.0)
        self.assertIsNone(supervised.action_timeout)
        self.assertEqual(supervised.log_level, "WARNING")
        verbose_supervisor = parser.parse_args(
            ["supervisor", "run", "--log-level", "debug"]
        )
        self.assertEqual(verbose_supervisor.log_level, "DEBUG")
        for invalid_limit in ("-1", "501", "1.5"):
            with (
                self.subTest(invalid_limit=invalid_limit),
                redirect_stderr(io.StringIO()),
                self.assertRaises(SystemExit) as invalid,
            ):
                parser.parse_args(
                    ["control-room", "show", "--history-limit", invalid_limit]
                )
            self.assertEqual(invalid.exception.code, 2)
        for invalid_port in ("-1", "65536", "1.5"):
            with (
                self.subTest(invalid_port=invalid_port),
                redirect_stderr(io.StringIO()),
                self.assertRaises(SystemExit) as invalid,
            ):
                parser.parse_args(["control-room", "serve", "--port", invalid_port])
            self.assertEqual(invalid.exception.code, 2)
        for invalid_timeout in ("0", "-1", "nan", "inf", "not-a-number"):
            with (
                self.subTest(invalid_timeout=invalid_timeout),
                redirect_stderr(io.StringIO()),
                self.assertRaises(SystemExit) as invalid,
            ):
                parser.parse_args(
                    [
                        "run",
                        "execute",
                        "run_" + "1" * 32,
                        "--run-timeout",
                        invalid_timeout,
                    ]
                )
            self.assertEqual(invalid.exception.code, 2)
            with (
                self.subTest(candidate_timeout=invalid_timeout),
                redirect_stderr(io.StringIO()),
                self.assertRaises(SystemExit) as invalid_candidate,
            ):
                parser.parse_args(
                    [
                        "candidate",
                        "show",
                        "cnd_" + "2" * 32,
                        "--operation-timeout",
                        invalid_timeout,
                    ]
                )
            self.assertEqual(invalid_candidate.exception.code, 2)
        for option, invalid_values in (
            ("--max-workers", ("0", "33", "1.5")),
            ("--action-lease-seconds", ("9", "3601", "1.5")),
        ):
            for invalid_value in invalid_values:
                with (
                    self.subTest(option=option, invalid_value=invalid_value),
                    redirect_stderr(io.StringIO()),
                    self.assertRaises(SystemExit) as invalid,
                ):
                    parser.parse_args(["supervisor", "run", option, invalid_value])
                self.assertEqual(invalid.exception.code, 2)

        root = Path(self.temporary.name)
        home = root / "home"
        cases = (
            (
                {"MAGIC_GLASS_BOX_DB": str(root / "current.db")},
                root / "current.db",
            ),
            ({"HEX_DB": str(root / "legacy.db")}, root / "legacy.db"),
            (
                {
                    "MAGIC_GLASS_BOX_DB": str(root / "current.db"),
                    "HEX_DB": str(root / "legacy.db"),
                },
                root / "current.db",
            ),
            (
                {"MAGIC_GLASS_BOX_STATE_DIR": str(root / "current-state")},
                root / "current-state" / "control-plane.db",
            ),
            (
                {"HEX_STATE_DIR": str(root / "legacy-state")},
                root / "legacy-state" / "hex.db",
            ),
            (
                {"XDG_STATE_HOME": str(root / "xdg")},
                root / "xdg" / "magic-glass-box" / "control-plane.db",
            ),
            (
                {},
                home / ".local" / "state" / "magic-glass-box" / "control-plane.db",
            ),
        )
        for environment, expected in cases:
            isolated_environment = dict(environment)
            mutant = os.environ.get("MUTANT_UNDER_TEST")
            if mutant is not None:
                isolated_environment["MUTANT_UNDER_TEST"] = mutant
            with (
                self.subTest(environment=environment),
                mock.patch.dict(os.environ, isolated_environment, clear=True),
                mock.patch("magic_glass_box.storage.core.Path.home", return_value=home),
            ):
                parsed = build_parser().parse_args(["status"])
            self.assertEqual(parsed.db, expected)

    def test_interaction_answer_dispatches_only_redacted_confirmation(self) -> None:
        interaction_id = "int_" + "1" * 32
        response_item_id = "itm_" + "2" * 32
        fake = FakeControlPlane()
        stdout = io.StringIO()

        with (
            mock.patch("magic_glass_box.cli.ControlPlane", return_value=fake),
            redirect_stdout(stdout),
        ):
            status = main(
                [
                    "--db",
                    str(self.database),
                    "interaction",
                    "answer",
                    interaction_id,
                    "--response-item",
                    response_item_id,
                    "--expected-version",
                    "1",
                ]
            )

        self.assertEqual(status, 0)
        self.assertEqual(
            fake.calls[-1],
            (
                "interaction.answer",
                {
                    "interaction_id": interaction_id,
                    "response_item_id": response_item_id,
                    "expected_version": 1,
                },
            ),
        )
        self.assertEqual(
            json.loads(stdout.getvalue()),
            {
                "interaction_id": interaction_id,
                "interaction_state": "answered",
                "interaction_version": 2,
                "response_item_id": response_item_id,
                "run_id": "run_" + "2" * 32,
                "run_state": "queued",
                "run_version": 5,
            },
        )
        self.assertNotIn("PRIVATE RESPONSE", stdout.getvalue())

    def test_command_tree_help_and_root_db_option_are_an_explicit_contract(
        self,
    ) -> None:
        parser = build_parser()

        def command_help(
            current: argparse.ArgumentParser,
        ) -> tuple[dict[str, str | None], dict[str, argparse.ArgumentParser]]:
            subcommands = next(
                (
                    action
                    for action in current._actions
                    if isinstance(action, argparse._SubParsersAction)
                ),
                None,
            )
            if subcommands is None:
                return {}, {}
            helps = {
                choice.dest: choice.help for choice in subcommands._choices_actions
            }
            return helps, dict(subcommands.choices)

        root_help, root_commands = command_help(parser)
        self.assertEqual(
            root_help,
            {
                "init": "initialize the private state database",
                "status": "validate state and show object counts",
                "backup": "create and restore coherent state backups",
                "control-room": "inspect redacted operational state",
                "user": "manage local users",
                "worker-storage": "manage quota-backed worker storage",
                "krab": "manage and query Krab connections",
                "project": "manage project context",
                "profile": "manage agent profiles",
                "inference-connector": (
                    "manage credential-isolated inference connectors"
                ),
                "service-sidecar": (
                    "manage provider-neutral service sidecars and operations"
                ),
                "capability": ("bind project capabilities to explicit controllers"),
                "workflow": "manage bounded workflow prescriptions",
                "discovery": "manage bounded Discovery prescriptions",
                "advisory": "manage bounded advisory review prescriptions",
                "provider": "manage scoped provider grants",
                "work-item": "manage durable work items",
                "interaction": "resolve durable agent interactions",
                "run": "manage agent runs",
                "supervisor": "run the autonomous control loop",
                "result": "inspect and apply retained work",
                "candidate": "materialize and inspect trusted candidates",
                "gate": "manage exact-input integration gates",
                "integration": "order, refold, and land exact candidates",
            },
        )
        expected_nested = {
            "backup": {
                "create": "create one coherent private state backup",
                "verify": "verify one state backup without restoring it",
                "restore": "restore one backup into a new private state directory",
            },
            "control-room": {
                "show": "show one consistent redacted snapshot",
                "serve": "serve the interactive loopback control room",
            },
            "user": {"add": "add a local user"},
            "worker-storage": {
                "pool-add": "register one immutable enforcement pool",
                "pool-show": "show one storage pool and reservations",
                "pool-list": "list registered worker storage pools",
                "pool-revoke": "revoke one unused enforcement pool",
            },
            "krab": {
                "instance-add": "add a Krab origin",
                "instance-contract": "select a Krab wire contract",
                "identity-add": "verify and retain a Krab credential reference",
                "activity": "read metadata-only project activity",
                "projects": "list projects visible to one Krab identity",
                "sessions": "list sessions visible in one Krab project",
                "claims": "read one bounded Krab work-claim queue",
                "claim-submit": "atomically submit one claim for review",
                "claim-review": "atomically record one claim verdict",
                "session-create": "create a bounded Krab session",
                "session-close": "close a terminal Krab session",
                "inbox": "read one identity's bounded project inbox",
                "inbox-ack": "acknowledge handled inbox events",
                "send": "send one bounded Krab session item",
                "item-show": "read one Krab session item",
                "item-status": "transition one Krab session item",
            },
            "project": {
                "add": "verify and register a visible Krab project",
                "revise": "append an immutable project-context revision",
            },
            "profile": {
                "add": "create a versioned agent profile",
                "revise": "append an immutable profile revision",
            },
            "workflow": {
                "policy-create": "create a portable workflow policy",
                "policy-revise": "append an immutable workflow policy revision",
                "policy-show": "show one portable workflow policy revision",
                "policy-list": "list latest portable workflow policies",
                "activation-create": "activate one exact policy for a project",
                "activation-revise": (
                    "append an owner-acknowledged activation revision"
                ),
                "activation-show": ("show one project workflow activation revision"),
                "activation-list": "list latest project workflow activations",
                "wake-show": "show one durable workflow manual wake",
                "wake-list": "list durable workflow manual wakes",
                "wake-ack": "acknowledge one exact workflow manual wake",
                "wake-transition": (
                    "record explicit delivery, expiry, or escalation for one wake"
                ),
                "wake-availability": (
                    "record recipient availability separately from wake acknowledgement"
                ),
                "config-create": "create a versioned workflow configuration",
                "config-revise": "append an immutable configuration revision",
                "config-show": "show one workflow configuration revision",
                "config-list": "list latest workflow configurations",
                "start": "start one exact pinned workflow execution",
                "show": "show one workflow execution and event stream",
                "list": "list bounded workflow executions",
                "cancel": "cancel one active workflow execution",
                "ruling-show": "show one durable workflow ruling",
                "ruling-resolve": "resolve one durable workflow ruling",
                "provider-intent": (
                    "bind project-local publication and change metadata to a workflow"
                ),
                "provider-target": "bind a provider resource to a pre-policy workflow",
                "manual-plan": "issue the workflow's exact manual landing plan",
                "closeout-declare": (
                    "declare owner-authored closeout and bounded follow-up obligations"
                ),
                "obligation-show": "show one workflow closeout obligation",
                "obligation-list": "list workflow closeout obligations",
                "obligation-resolve": "resolve one workflow closeout obligation",
            },
            "discovery": {
                "config-create": "create a versioned Discovery configuration",
                "config-revise": (
                    "append an immutable Discovery configuration revision"
                ),
                "config-show": "show one Discovery configuration revision",
                "config-list": "list latest Discovery configurations",
                "start": "start one exact pinned Discovery execution",
                "show": "show one Discovery execution and event stream",
                "list": "list bounded Discovery executions",
                "cancel": "cancel one active Discovery execution",
            },
            "advisory": {
                "config-create": "create a versioned advisory configuration",
                "config-revise": (
                    "append an immutable advisory configuration revision"
                ),
                "config-show": "show one advisory configuration revision",
                "config-list": "list latest advisory configurations",
                "start": "start one exact-candidate advisory review",
                "show": "show one advisory execution and event stream",
                "list": "list bounded advisory executions",
                "cancel": "cancel one active advisory execution",
            },
            "provider": {
                "connector-add": "add a connector-bound provider grant",
                "show": "show provider policy and lifecycle metadata",
                "revoke": "revoke a provider grant",
            },
            "inference-connector": {
                "register": "register immutable connector authority",
                "show": "show connector authority and lifecycle metadata",
                "list": "list connector authority and lifecycle metadata",
                "revoke": "revoke an inference connector",
            },
            "service-sidecar": {
                "register": "register immutable service-sidecar authority",
                "show": "show service-sidecar authority and lifecycle metadata",
                "list": "list service-sidecar authority and lifecycle metadata",
                "revoke": "revoke a service sidecar",
                "operation-create": "create one exact durable service operation",
                "operation-show": "show one durable service operation",
                "operation-list": "list recent durable service operations",
                "operation-execute": "invoke one authorized service operation",
                "operation-reconcile": ("reconcile one uncertain service operation"),
                "execution-submit-create": (
                    "derive one exact remote execution submission"
                ),
                "execution-followup-create": (
                    "derive inspect, cancel, or collect from a submission"
                ),
            },
            "capability": {
                "bind": "bind one project capability to a controller",
                "show": "show one project capability binding",
                "list": "list project capability bindings",
                "unbind": "disable one project capability binding",
            },
            "work-item": {
                "import": "create or update a normalized work item",
                "import-operation": "import one completed provider work read",
                "show": "show work-item lifecycle metadata",
                "complete": "seal completed work memory",
                "reopen": "start a fresh work-memory generation",
            },
            "interaction": {
                "answer": "bind one explicit Krab response item",
            },
            "run": {
                "create": "create a pinned run record",
                "cancel": "request stop for a queued or active run",
                "retry": ("create an audited successor with the same pinned profile"),
                "reassign": "create an audited successor for another profile",
                "show": "show a run and its event stream",
                "execute": "execute one queued run in its pinned sandbox",
                "reconcile": (
                    "clean and fail runs interrupted by an orchestrator restart"
                ),
            },
            "supervisor": {"run": "advance opted-in work until stopped"},
            "result": {
                "show": "verify and show one retained attempt result",
                "apply": "apply one retained result after conflict preflight",
            },
            "candidate": {
                "create": "materialize one retained result as a candidate",
                "show": "verify and show one trusted candidate",
                "list": "list recent durable candidates without reading Git objects",
            },
            "gate": {
                "policy-create": "pin a gate policy to one exact candidate",
                "policy-show": "show one immutable gate policy",
                "policy-list": "list recent immutable gate policies",
                "review-create": "create a candidate-backed independent review run",
                "review-record": "record independent-review evidence",
                "maintainer-record": (
                    "record an authorized product disposition for an exact candidate"
                ),
                "maintainer-list": "list append-only maintainer dispositions",
                "changes-create": (
                    "return a changes-requested candidate and feedback to a "
                    "developer run"
                ),
                "validate": "run one pinned local validation gate",
                "evidence-list": "list append-only gate evidence",
                "readiness": "derive current exact-input readiness",
            },
            "integration": {
                "dependency-add": "add a hard work-item landing dependency",
                "dependency-remove": "remove a hard landing dependency",
                "dependency-list": "list durable work-item landing dependencies",
                "enqueue": "queue one gate policy for its integration ref",
                "show": "show one integration queue item and its event stream",
                "list": "list durable integration queue items",
                "refold": (
                    "replay an original result onto the current integration base"
                ),
                "activate": ("bind a fresh folded policy and return the item to queue"),
                "claim": "lease one ready item on its serialized ref lane",
                "release": "release a claimed item before authority is issued",
                "cancel": "cancel an item before landing authority is issued",
                "plan": "issue an exact argv-only manual landing plan",
                "plan-show": "show one issued plan without its raw nonce",
                "plan-reissue": (
                    "replace a lost plan nonce without releasing its lane"
                ),
                "receipt": "record one nonce-bound landed or not-landed outcome",
                "provider-issue": (
                    "issue exact landing authority to the bound provider"
                ),
                "provider-show": (
                    "show one provider landing and its service operation"
                ),
                "provider-execute": "execute and settle one provider landing",
                "provider-settle": ("settle one externally completed provider landing"),
            },
        }
        for command, expected_help in expected_nested.items():
            with self.subTest(command=command):
                nested_help, _ = command_help(root_commands[command])
                self.assertEqual(nested_help, expected_help)

        db_action = next(action for action in parser._actions if action.dest == "db")
        self.assertEqual(db_action.option_strings, ["--db"])
        self.assertIs(db_action.type, Path)
        self.assertIsInstance(db_action.default, Path)
        self.assertEqual(db_action.help, "control-plane database path")

    def test_workflow_commands_parse_documents_and_dispatch_exact_authority(
        self,
    ) -> None:
        policy_path = Path(self.temporary.name) / "workflow.json"
        policy = {
            "schema_version": 1,
            "review_separation": "different_profile_and_identity",
            "maintainer_approval": True,
            "validations": [],
            "max_correction_rounds": 3,
            "landing_mode": "manual",
        }
        policy_path.write_text(json.dumps(policy), encoding="utf-8")
        body_path = Path(self.temporary.name) / "provider-intent-body.md"
        body_path.write_text("Exact project-local proposal.\n", encoding="utf-8")
        closeout_path = Path(self.temporary.name) / "workflow-closeout.json"
        closeout_value = {
            "schema_version": 1,
            "obligations": [
                {
                    "kind": "deferred_validation",
                    "obligation": "mutation",
                    "deadline": "2026-11-03T12:00:00Z",
                    "reason": "Repeat the bounded survivor audit.",
                }
            ],
        }
        closeout_path.write_text(json.dumps(closeout_value), encoding="utf-8")
        expected_closeout = WorkflowCloseoutDeclaration.from_mapping(closeout_value)
        resolution_path = Path(self.temporary.name) / "closeout-resolution.md"
        resolution_path.write_text(
            "Focused mutation rerun met the portable policy floor.\n",
            encoding="utf-8",
        )
        expected_spec = WorkflowConfigurationSpec.from_mapping(policy)
        fake = FakeControlPlane()
        cases = (
            (
                [
                    "workflow",
                    "provider-intent",
                    "wfx_" + "4" * 32,
                    "--expected-version",
                    "6",
                    "--head-ref",
                    "refs/heads/mgb/candidate",
                    "--title",
                    "Bounded candidate",
                    "--body-file",
                    str(body_path),
                    "--draft",
                    "--configured-by",
                    "operator",
                ],
                (
                    "workflow.provider-intent",
                    {
                        "execution_id": "wfx_" + "4" * 32,
                        "expected_version": 6,
                        "head_ref": "refs/heads/mgb/candidate",
                        "title": "Bounded candidate",
                        "body": "Exact project-local proposal.\n",
                        "draft": True,
                        "configured_by_handle": "operator",
                    },
                ),
            ),
            (
                [
                    "workflow",
                    "config-create",
                    "default",
                    "--project",
                    "box-project",
                    "--producer",
                    "Producer",
                    "--reviewer",
                    "Reviewer",
                    "--spec",
                    str(policy_path),
                    "--created-by",
                    "operator",
                ],
                (
                    "workflow.config-create",
                    {
                        "project_key": "box-project",
                        "name": "default",
                        "spec": expected_spec,
                        "producer_profile_name": "Producer",
                        "reviewer_profile_name": "Reviewer",
                        "created_by_handle": "operator",
                    },
                ),
            ),
            (
                [
                    "workflow",
                    "config-revise",
                    "default",
                    "--project",
                    "box-project",
                    "--producer",
                    "Producer",
                    "--reviewer",
                    "Reviewer",
                    "--spec",
                    str(policy_path),
                    "--created-by",
                    "operator",
                ],
                (
                    "workflow.config-revise",
                    {
                        "project_key": "box-project",
                        "name": "default",
                        "spec": expected_spec,
                        "producer_profile_name": "Producer",
                        "reviewer_profile_name": "Reviewer",
                        "created_by_handle": "operator",
                    },
                ),
            ),
            (
                [
                    "workflow",
                    "config-show",
                    "default",
                    "--project",
                    "box-project",
                    "--version",
                    "2",
                ],
                (
                    "workflow.config-show",
                    {
                        "project_key": "box-project",
                        "name": "default",
                        "version": 2,
                    },
                ),
            ),
            (
                ["workflow", "config-list", "--project", "box-project"],
                ("workflow.config-list", {"project_key": "box-project"}),
            ),
            (
                [
                    "workflow",
                    "start",
                    "default",
                    "--project",
                    "box-project",
                    "--work-item",
                    "wki_" + "1" * 32,
                    "--source-revision",
                    "a" * 40,
                    "--expected-configuration-version",
                    "2",
                    "--expected-context-version",
                    "ctx_" + "2" * 32,
                    "--expected-work-item-version",
                    "wiv_" + "3" * 32,
                    "--expected-thread-generation",
                    "1",
                    "--expected-thread-version",
                    "4",
                    "--expected-activation-version",
                    "1",
                    "--discovery-execution",
                    "dxe_" + "9" * 32,
                    "--idempotency-key",
                    "workflow-start-1",
                    "--requested-by",
                    "operator",
                ],
                (
                    "workflow.start",
                    {
                        "project_key": "box-project",
                        "configuration_name": "default",
                        "work_item_id": "wki_" + "1" * 32,
                        "source_revision": "a" * 40,
                        "expected_configuration_version": 2,
                        "expected_context_version_id": "ctx_" + "2" * 32,
                        "expected_work_item_version_id": "wiv_" + "3" * 32,
                        "expected_thread_generation": 1,
                        "expected_thread_version": 4,
                        "expected_activation_version": 1,
                        "discovery_execution_id": "dxe_" + "9" * 32,
                        "idempotency_key": "workflow-start-1",
                        "requested_by_handle": "operator",
                    },
                ),
            ),
            (
                ["workflow", "show", "wfx_" + "4" * 32],
                (
                    "workflow.show",
                    {"execution_id": "wfx_" + "4" * 32},
                ),
            ),
            (
                [
                    "workflow",
                    "list",
                    "--project",
                    "box-project",
                    "--state",
                    "cancelled",
                    "--limit",
                    "25",
                ],
                (
                    "workflow.list",
                    {
                        "project_key": "box-project",
                        "state": "cancelled",
                        "limit": 25,
                    },
                ),
            ),
            (
                [
                    "workflow",
                    "cancel",
                    "wfx_" + "4" * 32,
                    "--expected-version",
                    "1",
                    "--cancelled-by",
                    "operator",
                    "--reason",
                    "stop now",
                ],
                (
                    "workflow.cancel",
                    {
                        "execution_id": "wfx_" + "4" * 32,
                        "expected_version": 1,
                        "cancelled_by_handle": "operator",
                        "reason": "stop now",
                    },
                ),
            ),
            (
                ["workflow", "ruling-show", "wri_" + "5" * 32],
                (
                    "workflow.ruling-show",
                    {"ruling_id": "wri_" + "5" * 32},
                ),
            ),
            (
                [
                    "workflow",
                    "ruling-resolve",
                    "wri_" + "5" * 32,
                    "--expected-version",
                    "1",
                    "--decision",
                    "continue",
                    "--resolved-by",
                    "operator",
                ],
                (
                    "workflow.ruling-resolve",
                    {
                        "ruling_id": "wri_" + "5" * 32,
                        "expected_version": 1,
                        "decision": "continue",
                        "resolved_by_handle": "operator",
                    },
                ),
            ),
            (
                [
                    "workflow",
                    "ruling-resolve",
                    "wri_" + "5" * 32,
                    "--expected-version",
                    "1",
                    "--decision",
                    "continue",
                    "--resolved-by",
                    "operator",
                    "--validation-correction-review-id",
                    "mrv_" + "6" * 32,
                ],
                (
                    "workflow.ruling-resolve",
                    {
                        "ruling_id": "wri_" + "5" * 32,
                        "expected_version": 1,
                        "decision": "continue",
                        "resolved_by_handle": "operator",
                        "validation_correction_review_id": "mrv_" + "6" * 32,
                    },
                ),
            ),
            (
                [
                    "workflow",
                    "provider-target",
                    "wfx_" + "4" * 32,
                    "--expected-version",
                    "6",
                    "--resource-id",
                    "42",
                    "--merge-method",
                    "squash",
                    "--configured-by",
                    "operator",
                ],
                (
                    "workflow.provider-target",
                    {
                        "execution_id": "wfx_" + "4" * 32,
                        "expected_version": 6,
                        "resource_id": "42",
                        "merge_method": "squash",
                        "configured_by_handle": "operator",
                    },
                ),
            ),
            (
                [
                    "workflow",
                    "closeout-declare",
                    "wfx_" + "4" * 32,
                    "--expected-version",
                    "12",
                    "--spec",
                    str(closeout_path),
                    "--declared-by",
                    "operator",
                ],
                (
                    "workflow.closeout-declare",
                    {
                        "execution_id": "wfx_" + "4" * 32,
                        "expected_version": 12,
                        "declaration": expected_closeout,
                        "declared_by_handle": "operator",
                    },
                ),
            ),
            (
                ["workflow", "obligation-show", "wco_" + "5" * 32],
                (
                    "workflow.obligation-show",
                    {"obligation_id": "wco_" + "5" * 32},
                ),
            ),
            (
                [
                    "workflow",
                    "obligation-list",
                    "--execution",
                    "wfx_" + "4" * 32,
                    "--open-only",
                ],
                (
                    "workflow.obligation-list",
                    {
                        "execution_id": "wfx_" + "4" * 32,
                        "open_only": True,
                        "limit": 100,
                    },
                ),
            ),
            (
                [
                    "workflow",
                    "obligation-resolve",
                    "wco_" + "5" * 32,
                    "--expected-version",
                    "1",
                    "--resolution-file",
                    str(resolution_path),
                    "--resolved-by",
                    "operator",
                ],
                (
                    "workflow.obligation-resolve",
                    {
                        "obligation_id": "wco_" + "5" * 32,
                        "expected_version": 1,
                        "resolution": (
                            "Focused mutation rerun met the portable policy floor.\n"
                        ),
                        "resolved_by_handle": "operator",
                    },
                ),
            ),
        )
        for arguments, expected_call in cases:
            with self.subTest(arguments=arguments):
                stdout = io.StringIO()
                with (
                    mock.patch("magic_glass_box.cli.ControlPlane", return_value=fake),
                    redirect_stdout(stdout),
                ):
                    status = main(["--db", str(self.database), *arguments])
                self.assertEqual(status, 0)
                self.assertEqual(fake.calls[-1], expected_call)

    def test_workflow_policy_and_activation_commands_dispatch_exact_contracts(
        self,
    ) -> None:
        policy_path = Path(self.temporary.name) / "portable-policy.json"
        policy_value = {
            "schema_version": 1,
            "prescription": {
                "key": "implementation-v1",
                "revision": (
                    "b165a0973686c2e87ed8b4150e919e88f826b8558fe560eafcb256a87b5d75ff"
                ),
            },
            "evidence_floor": [
                "maintainer_disposition",
                "reviewed_content",
                "validated_execution",
            ],
            "validation_obligations": ["coverage", "mutation", "tests"],
            "resource_maxima": {
                "review_rounds": 4,
                "seat_count": 4,
                "shared_host_concurrency": 2,
                "wall_time_seconds": 21600,
            },
            "wake_mode": "manual",
            "required_capabilities": [
                {"mode": "effect", "name": "change.open", "version": 1},
                {"mode": "effect", "name": "landing.invoke", "version": 1},
                {"mode": "effect", "name": "refs.publish", "version": 1},
            ],
            "landing_methods": ["squash"],
            "allow_deferred_validation": True,
        }
        policy_path.write_text(json.dumps(policy_value), encoding="utf-8")
        expected_policy = WorkflowPolicySpec.from_mapping(policy_value)

        activation_path = Path(self.temporary.name) / "activation.json"
        activation_value = {
            "schema_version": 1,
            "policy_sha256": expected_policy.digest,
            "workflow_configuration_version_id": "wfv_" + "1" * 32,
            "validation_bindings": [
                {"obligation": "coverage", "validation": "coverage"},
                {"obligation": "mutation", "validation": "mutation"},
                {"obligation": "tests", "validation": "unit"},
            ],
            "capability_bindings": [
                {
                    "binding_id": "cpb_" + "2" * 32,
                    "mode": "effect",
                    "name": "change.open",
                    "version": 1,
                },
                {
                    "binding_id": "cpb_" + "3" * 32,
                    "mode": "effect",
                    "name": "landing.invoke",
                    "version": 1,
                },
                {
                    "binding_id": "cpb_" + "4" * 32,
                    "mode": "effect",
                    "name": "refs.publish",
                    "version": 1,
                },
            ],
            "resources": {
                "review_rounds": 3,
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
        activation_path.write_text(json.dumps(activation_value), encoding="utf-8")
        expected_activation = WorkflowActivationSpec.from_mapping(activation_value)
        fake = FakeControlPlane()
        cases = (
            (
                [
                    "workflow",
                    "policy-create",
                    "implementation",
                    "--spec",
                    str(policy_path),
                    "--created-by",
                    "operator",
                ],
                (
                    "workflow.policy-create",
                    {
                        "name": "implementation",
                        "spec": expected_policy,
                        "created_by_handle": "operator",
                    },
                ),
            ),
            (
                [
                    "workflow",
                    "policy-revise",
                    "implementation",
                    "--spec",
                    str(policy_path),
                    "--created-by",
                    "operator",
                ],
                (
                    "workflow.policy-revise",
                    {
                        "name": "implementation",
                        "spec": expected_policy,
                        "created_by_handle": "operator",
                    },
                ),
            ),
            (
                ["workflow", "policy-show", "implementation", "--version", "2"],
                (
                    "workflow.policy-show",
                    {"name": "implementation", "version": 2},
                ),
            ),
            (
                ["workflow", "policy-list"],
                ("workflow.policy-list", {}),
            ),
            (
                [
                    "workflow",
                    "activation-create",
                    "--project",
                    "box-project",
                    "--policy",
                    "implementation",
                    "--expected-policy-version",
                    "2",
                    "--spec",
                    str(activation_path),
                    "--acknowledged-by",
                    "operator",
                ],
                (
                    "workflow.activation-create",
                    {
                        "project_key": "box-project",
                        "policy_name": "implementation",
                        "expected_policy_version": 2,
                        "spec": expected_activation,
                        "acknowledged_by_handle": "operator",
                    },
                ),
            ),
            (
                [
                    "workflow",
                    "activation-revise",
                    "--project",
                    "box-project",
                    "--policy",
                    "implementation",
                    "--expected-policy-version",
                    "2",
                    "--spec",
                    str(activation_path),
                    "--acknowledged-by",
                    "operator",
                ],
                (
                    "workflow.activation-revise",
                    {
                        "project_key": "box-project",
                        "policy_name": "implementation",
                        "expected_policy_version": 2,
                        "spec": expected_activation,
                        "acknowledged_by_handle": "operator",
                    },
                ),
            ),
            (
                [
                    "workflow",
                    "activation-show",
                    "--project",
                    "box-project",
                    "--version",
                    "2",
                ],
                (
                    "workflow.activation-show",
                    {"project_key": "box-project", "version": 2},
                ),
            ),
            (
                ["workflow", "activation-list", "--project", "box-project"],
                (
                    "workflow.activation-list",
                    {"project_key": "box-project"},
                ),
            ),
            (
                ["workflow", "wake-show", "wwk_" + "1" * 32],
                (
                    "workflow.wake-show",
                    {"wake_id": "wwk_" + "1" * 32},
                ),
            ),
            (
                [
                    "workflow",
                    "wake-list",
                    "--execution",
                    "wfx_" + "2" * 32,
                    "--run",
                    "run_" + "3" * 32,
                ],
                (
                    "workflow.wake-list",
                    {
                        "execution_id": "wfx_" + "2" * 32,
                        "run_id": "run_" + "3" * 32,
                    },
                ),
            ),
            (
                [
                    "workflow",
                    "wake-ack",
                    "wwk_" + "1" * 32,
                    "--expected-version",
                    "1",
                    "--acknowledged-by",
                    "operator",
                ],
                (
                    "workflow.wake-ack",
                    {
                        "wake_id": "wwk_" + "1" * 32,
                        "expected_version": 1,
                        "acknowledged_by_handle": "operator",
                    },
                ),
            ),
            (
                [
                    "workflow",
                    "wake-transition",
                    "wwk_" + "1" * 32,
                    "--state",
                    "delivered",
                    "--expected-version",
                    "1",
                    "--actor",
                    "operator",
                ],
                (
                    "workflow.wake-transition",
                    {
                        "wake_id": "wwk_" + "1" * 32,
                        "expected_version": 1,
                        "target_state": "delivered",
                        "actor_handle": "operator",
                    },
                ),
            ),
            (
                [
                    "workflow",
                    "wake-availability",
                    "wwk_" + "1" * 32,
                    "--state",
                    "blocked_on",
                    "--expected-version",
                    "2",
                    "--blocked-on",
                    "maintainer",
                    "--observed-by",
                    "operator",
                    "--idempotency-key",
                    "wake-availability-0001",
                ],
                (
                    "workflow.wake-availability",
                    {
                        "wake_id": "wwk_" + "1" * 32,
                        "expected_wake_version": 2,
                        "state": "blocked_on",
                        "unavailable_until": None,
                        "blocked_on": "maintainer",
                        "observed_by_handle": "operator",
                        "idempotency_key": "wake-availability-0001",
                    },
                ),
            ),
        )
        for arguments, expected_call in cases:
            with self.subTest(arguments=arguments):
                stdout = io.StringIO()
                with (
                    mock.patch("magic_glass_box.cli.ControlPlane", return_value=fake),
                    redirect_stdout(stdout),
                ):
                    status = main(["--db", str(self.database), *arguments])
                self.assertEqual(status, 0)
                self.assertEqual(fake.calls[-1], expected_call)

    def test_discovery_commands_parse_documents_and_dispatch_exact_authority(
        self,
    ) -> None:
        spec_path = Path(self.temporary.name) / "discovery.json"
        spec_value = {
            "schema_version": 1,
            "max_findings": 16,
            "max_must_items": 5,
            "max_follow_up_proposals": 8,
        }
        spec_path.write_text(json.dumps(spec_value), encoding="utf-8")
        expected_spec = DiscoveryConfigurationSpec.from_mapping(spec_value)
        fake = FakeControlPlane()
        execution_id = "dex_" + "4" * 32
        cases = (
            (
                [
                    "discovery",
                    "config-create",
                    "default",
                    "--project",
                    "box-project",
                    "--investigator",
                    "Investigator",
                    "--coordinator",
                    "Coordinator",
                    "--spec",
                    str(spec_path),
                    "--created-by",
                    "operator",
                ],
                (
                    "discovery.config-create",
                    {
                        "project_key": "box-project",
                        "name": "default",
                        "spec": expected_spec,
                        "investigator_profile_name": "Investigator",
                        "coordinator_profile_name": "Coordinator",
                        "created_by_handle": "operator",
                    },
                ),
            ),
            (
                [
                    "discovery",
                    "config-revise",
                    "default",
                    "--project",
                    "box-project",
                    "--investigator",
                    "Investigator",
                    "--coordinator",
                    "Coordinator",
                    "--spec",
                    str(spec_path),
                    "--created-by",
                    "operator",
                ],
                (
                    "discovery.config-revise",
                    {
                        "project_key": "box-project",
                        "name": "default",
                        "spec": expected_spec,
                        "investigator_profile_name": "Investigator",
                        "coordinator_profile_name": "Coordinator",
                        "created_by_handle": "operator",
                    },
                ),
            ),
            (
                [
                    "discovery",
                    "config-show",
                    "default",
                    "--project",
                    "box-project",
                    "--version",
                    "2",
                ],
                (
                    "discovery.config-show",
                    {
                        "project_key": "box-project",
                        "name": "default",
                        "version": 2,
                    },
                ),
            ),
            (
                ["discovery", "config-list", "--project", "box-project"],
                ("discovery.config-list", {"project_key": "box-project"}),
            ),
            (
                [
                    "discovery",
                    "start",
                    "default",
                    "--project",
                    "box-project",
                    "--work-item",
                    "wki_" + "1" * 32,
                    "--source-revision",
                    "a" * 40,
                    "--expected-configuration-version",
                    "2",
                    "--expected-context-version",
                    "ctx_" + "2" * 32,
                    "--expected-work-item-version",
                    "wiv_" + "3" * 32,
                    "--expected-thread-generation",
                    "1",
                    "--expected-thread-version",
                    "4",
                    "--krab-session",
                    "ses_" + "5" * 32,
                    "--krab-claim",
                    "clm_" + "6" * 32,
                    "--idempotency-key",
                    "discovery-start-1",
                    "--requested-by",
                    "operator",
                ],
                (
                    "discovery.start",
                    {
                        "project_key": "box-project",
                        "configuration_name": "default",
                        "work_item_id": "wki_" + "1" * 32,
                        "source_revision": "a" * 40,
                        "expected_configuration_version": 2,
                        "expected_context_version_id": "ctx_" + "2" * 32,
                        "expected_work_item_version_id": "wiv_" + "3" * 32,
                        "expected_thread_generation": 1,
                        "expected_thread_version": 4,
                        "krab_session_id": "ses_" + "5" * 32,
                        "krab_claim_id": "clm_" + "6" * 32,
                        "idempotency_key": "discovery-start-1",
                        "requested_by_handle": "operator",
                    },
                ),
            ),
            (
                ["discovery", "show", execution_id],
                ("discovery.show", {"execution_id": execution_id}),
            ),
            (
                ["discovery", "list", "--project", "box-project"],
                (
                    "discovery.list",
                    {
                        "project_key": "box-project",
                        "state": None,
                        "limit": 100,
                    },
                ),
            ),
            (
                [
                    "discovery",
                    "list",
                    "--project",
                    "box-project",
                    "--state",
                    "failed",
                    "--limit",
                    "25",
                ],
                (
                    "discovery.list",
                    {
                        "project_key": "box-project",
                        "state": "failed",
                        "limit": 25,
                    },
                ),
            ),
            (
                [
                    "discovery",
                    "cancel",
                    execution_id,
                    "--expected-version",
                    "1",
                    "--cancelled-by",
                    "operator",
                    "--reason",
                    "stop now",
                ],
                (
                    "discovery.cancel",
                    {
                        "execution_id": execution_id,
                        "expected_version": 1,
                        "cancelled_by_handle": "operator",
                        "reason": "stop now",
                    },
                ),
            ),
        )
        for arguments, expected_call in cases:
            with self.subTest(arguments=arguments):
                stdout = io.StringIO()
                with (
                    mock.patch("magic_glass_box.cli.ControlPlane", return_value=fake),
                    redirect_stdout(stdout),
                ):
                    status = main(["--db", str(self.database), *arguments])
                self.assertEqual(status, 0)
                self.assertEqual(fake.calls[-1], expected_call)

    def test_advisory_commands_parse_documents_and_dispatch_advisory_only_authority(
        self,
    ) -> None:
        spec_path = Path(self.temporary.name) / "advisory.json"
        spec_value = {
            "schema_version": 1,
            "max_findings_per_reviewer": 4,
            "max_challenges_per_reviewer": 3,
            "max_report_items": 8,
        }
        spec_path.write_text(json.dumps(spec_value), encoding="utf-8")
        expected_spec = AdvisoryConfigurationSpec.from_mapping(spec_value)
        fake = FakeControlPlane()
        execution_id = "arx_" + "4" * 32
        cases = (
            (
                [
                    "advisory",
                    "config-create",
                    "the-furies",
                    "--project",
                    "box-project",
                    "--reviewer-one",
                    "Reviewer One",
                    "--reviewer-two",
                    "Reviewer Two",
                    "--reviewer-three",
                    "Reviewer Three",
                    "--coordinator",
                    "Advisory Coordinator",
                    "--spec",
                    str(spec_path),
                    "--created-by",
                    "operator",
                ],
                (
                    "advisory.config-create",
                    {
                        "project_key": "box-project",
                        "name": "the-furies",
                        "spec": expected_spec,
                        "reviewer_one_profile_name": "Reviewer One",
                        "reviewer_two_profile_name": "Reviewer Two",
                        "reviewer_three_profile_name": "Reviewer Three",
                        "coordinator_profile_name": "Advisory Coordinator",
                        "created_by_handle": "operator",
                    },
                ),
            ),
            (
                [
                    "advisory",
                    "config-revise",
                    "the-furies",
                    "--project",
                    "box-project",
                    "--reviewer-one",
                    "Reviewer One",
                    "--reviewer-two",
                    "Reviewer Two",
                    "--reviewer-three",
                    "Reviewer Three",
                    "--coordinator",
                    "Advisory Coordinator",
                    "--spec",
                    str(spec_path),
                    "--created-by",
                    "operator",
                ],
                (
                    "advisory.config-revise",
                    {
                        "project_key": "box-project",
                        "name": "the-furies",
                        "spec": expected_spec,
                        "reviewer_one_profile_name": "Reviewer One",
                        "reviewer_two_profile_name": "Reviewer Two",
                        "reviewer_three_profile_name": "Reviewer Three",
                        "coordinator_profile_name": "Advisory Coordinator",
                        "created_by_handle": "operator",
                    },
                ),
            ),
            (
                [
                    "advisory",
                    "config-show",
                    "the-furies",
                    "--project",
                    "box-project",
                    "--version",
                    "2",
                ],
                (
                    "advisory.config-show",
                    {
                        "project_key": "box-project",
                        "name": "the-furies",
                        "version": 2,
                    },
                ),
            ),
            (
                ["advisory", "config-list", "--project", "box-project"],
                ("advisory.config-list", {"project_key": "box-project"}),
            ),
            (
                [
                    "advisory",
                    "start",
                    "the-furies",
                    "--project",
                    "box-project",
                    "--candidate",
                    "icd_" + "1" * 32,
                    "--expected-configuration-version",
                    "2",
                    "--expected-context-version",
                    "ctx_" + "2" * 32,
                    "--expected-work-item-version",
                    "wiv_" + "3" * 32,
                    "--expected-thread-generation",
                    "1",
                    "--expected-thread-version",
                    "4",
                    "--idempotency-key",
                    "advisory-start-1",
                    "--requested-by",
                    "operator",
                ],
                (
                    "advisory.start",
                    {
                        "project_key": "box-project",
                        "configuration_name": "the-furies",
                        "candidate_id": "icd_" + "1" * 32,
                        "expected_configuration_version": 2,
                        "expected_context_version_id": "ctx_" + "2" * 32,
                        "expected_work_item_version_id": "wiv_" + "3" * 32,
                        "expected_thread_generation": 1,
                        "expected_thread_version": 4,
                        "idempotency_key": "advisory-start-1",
                        "requested_by_handle": "operator",
                    },
                ),
            ),
            (
                ["advisory", "show", execution_id],
                ("advisory.show", {"execution_id": execution_id}),
            ),
            (
                [
                    "advisory",
                    "list",
                    "--project",
                    "box-project",
                    "--state",
                    "completed",
                    "--limit",
                    "25",
                ],
                (
                    "advisory.list",
                    {
                        "project_key": "box-project",
                        "state": "completed",
                        "limit": 25,
                    },
                ),
            ),
            (
                [
                    "advisory",
                    "cancel",
                    execution_id,
                    "--expected-version",
                    "3",
                    "--cancelled-by",
                    "operator",
                    "--reason",
                    "maintainer stopped advisory review",
                ],
                (
                    "advisory.cancel",
                    {
                        "execution_id": execution_id,
                        "expected_version": 3,
                        "cancelled_by_handle": "operator",
                        "reason": "maintainer stopped advisory review",
                    },
                ),
            ),
        )
        for arguments, expected_call in cases:
            with self.subTest(arguments=arguments):
                stdout = io.StringIO()
                with (
                    mock.patch("magic_glass_box.cli.ControlPlane", return_value=fake),
                    redirect_stdout(stdout),
                ):
                    status = main(["--db", str(self.database), *arguments])
                self.assertEqual(status, 0)
                self.assertEqual(fake.calls[-1], expected_call)

    def test_workflow_manual_plan_opens_both_object_stores(self) -> None:
        control = FakeControlPlane()
        result_store = FakeResultStore()
        candidate_store = FakeCandidateStore()
        execution_id = "wfx_" + "4" * 32
        stdout = io.StringIO()
        with (
            mock.patch("magic_glass_box.cli.ControlPlane", return_value=control),
            mock.patch(
                "magic_glass_box.cli._build_result_store", return_value=result_store
            ),
            mock.patch(
                "magic_glass_box.cli._build_candidate_store",
                return_value=candidate_store,
            ) as build_candidate_store,
            redirect_stdout(stdout),
        ):
            status = main(
                [
                    "--db",
                    str(self.database),
                    "workflow",
                    "manual-plan",
                    execution_id,
                    "--expected-version",
                    "6",
                    "--remote",
                    "upstream",
                    "--issued-by",
                    "operator",
                    "--operation-timeout",
                    "12.5",
                ]
            )
        self.assertEqual(status, 0)
        build_candidate_store.assert_called_once_with(control, timeout=12.5)
        self.assertEqual(
            control.calls[-1],
            (
                "workflow.manual-plan",
                {
                    "execution_id": execution_id,
                    "expected_version": 6,
                    "remote": "upstream",
                    "issued_by_handle": "operator",
                    "result_store": result_store,
                    "candidate_store": candidate_store,
                },
            ),
        )

    def test_execution_cancellation_and_reconciliation_use_the_coordinator(
        self,
    ) -> None:
        control = FakeControlPlane()
        coordinator = FakeRunCoordinator()
        result_store = FakeResultStore()
        cases = (
            (
                [
                    "run",
                    "execute",
                    "run_" + "1" * 32,
                    "--runtime-adapter",
                    "codex",
                    "--worker-storage-pool",
                    "local-tmpfs",
                    "--allow-unenforced-worker-storage",
                ],
                (
                    "execute",
                    {
                        "run_id": "run_" + "1" * 32,
                        "runtime_adapter": "codex",
                    },
                ),
                {"operation": "run.execute", "run_id": "run_" + "1" * 32},
            ),
            (
                ["run", "reconcile"],
                ("reconcile", {}),
                [{"operation": "run.reconcile"}],
            ),
            (
                [
                    "run",
                    "cancel",
                    "run_" + "2" * 32,
                    "--expected-version",
                    "3",
                    "--requested-by",
                    "operator",
                    "--reason",
                    "operator requested stop",
                ],
                ("reconcile", "run_" + "2" * 32),
                {"operation": "run.show", "run_id": "run_" + "2" * 32},
            ),
        )
        build_calls: list[Any] = []
        for arguments, expected_call, expected_output in cases:
            with self.subTest(arguments=arguments):
                stdout = io.StringIO()
                with (
                    mock.patch(
                        "magic_glass_box.cli.ControlPlane", return_value=control
                    ),
                    mock.patch(
                        "magic_glass_box.cli._build_run_coordinator",
                        return_value=coordinator,
                    ) as build,
                    mock.patch(
                        "magic_glass_box.cli._build_result_store",
                        return_value=result_store,
                    ),
                    redirect_stdout(stdout),
                ):
                    status = main(["--db", str(self.database), *arguments])
                build_calls.extend(build.mock_calls)
                self.assertEqual(status, 0)
                self.assertEqual(coordinator.calls[-1], expected_call)
                self.assertEqual(json.loads(stdout.getvalue()), expected_output)

        self.assertEqual(
            control.calls[-1],
            (
                "run.cancel",
                {
                    "run_id": "run_" + "2" * 32,
                    "requested_by_handle": "operator",
                    "expected_run_version": 3,
                    "reason": "operator requested stop",
                },
            ),
        )

        execute_build = next(
            call for call in build_calls if call.kwargs.get("run_timeout") is not None
        )
        self.assertTrue(execute_build.kwargs["allow_unenforced_worker_storage"])
        self.assertEqual(execute_build.kwargs["worker_storage_pool"], "local-tmpfs")

    def test_queued_run_cancellation_does_not_construct_docker_runtime(self) -> None:
        class QueuedRunControl(FakeControlPlane):
            def request_run_cancellation(
                self, run_id: str, **kwargs: object
            ) -> dict[str, object]:
                self.calls.append(("run.cancel", {"run_id": run_id, **kwargs}))
                return {"id": run_id, "state": "cancelled", "version": 4}

        control = QueuedRunControl()
        stdout = io.StringIO()
        with (
            mock.patch("magic_glass_box.cli.ControlPlane", return_value=control),
            mock.patch(
                "magic_glass_box.cli._build_result_store",
                side_effect=AssertionError("result store must remain cold"),
            ),
            mock.patch(
                "magic_glass_box.cli._build_run_coordinator",
                side_effect=AssertionError("Docker must remain cold"),
            ),
            redirect_stdout(stdout),
        ):
            status = main(
                [
                    "--db",
                    str(self.database),
                    "run",
                    "cancel",
                    "run_" + "2" * 32,
                    "--expected-version",
                    "3",
                    "--requested-by",
                    "operator",
                    "--reason",
                    "no longer needed",
                ]
            )

        self.assertEqual(status, 0)
        self.assertEqual(json.loads(stdout.getvalue())["state"], "cancelled")

    def test_control_room_server_prints_the_private_url_and_closes_cleanly(
        self,
    ) -> None:
        class FakeServer:
            control_url = "http://127.0.0.1:8766/private-token/"
            origin = "http://127.0.0.1:8766"

            def __init__(self) -> None:
                self.closed = False

            def serve_forever(self) -> None:
                raise KeyboardInterrupt

            def server_close(self) -> None:
                self.closed = True

        server = FakeServer()
        args = argparse.Namespace(host="127.0.0.1", port=8766, history_limit=25)
        stdout = io.StringIO()
        with (
            mock.patch(
                "magic_glass_box.cli.build_control_room_server",
                return_value=server,
            ) as build,
            redirect_stdout(stdout),
        ):
            status = _serve_control_room(args, FakeControlPlane(), FakeRunCoordinator())

        self.assertEqual(status, 0)
        self.assertTrue(server.closed)
        self.assertEqual(
            json.loads(stdout.getvalue()),
            {
                "binding": "http://127.0.0.1:8766",
                "control_room_url": "http://127.0.0.1:8766/private-token/",
                "network_scope": "loopback_only",
            },
        )
        self.assertEqual(build.call_args.kwargs["history_limit"], 25)

        with (
            mock.patch(
                "magic_glass_box.cli.build_control_room_server",
                side_effect=OSError("address already in use"),
            ),
            self.assertRaisesRegex(InputError, "address already in use"),
        ):
            _serve_control_room(args, FakeControlPlane(), FakeRunCoordinator())

    def test_control_room_serve_main_route_builds_one_coordinator(self) -> None:
        control = FakeControlPlane()
        coordinator = FakeRunCoordinator()
        with (
            mock.patch("magic_glass_box.cli.ControlPlane", return_value=control),
            mock.patch(
                "magic_glass_box.cli._build_run_coordinator",
                return_value=coordinator,
            ) as build,
            mock.patch("magic_glass_box.cli._build_result_store") as result_store,
            mock.patch(
                "magic_glass_box.cli._serve_control_room", return_value=0
            ) as serve,
        ):
            status = main(
                [
                    "--db",
                    str(self.database),
                    "control-room",
                    "serve",
                    "--port",
                    "0",
                    "--history-limit",
                    "3",
                    "--worker-storage-pool",
                    "local-tmpfs",
                    "--allow-unenforced-worker-storage",
                ]
            )

        self.assertEqual(status, 0)
        result_store.assert_called_once_with(control)
        build.assert_called_once_with(
            control,
            result_store=result_store.return_value,
            allow_unenforced_worker_storage=True,
            worker_storage_pool="local-tmpfs",
        )
        serve.assert_called_once()
        served_args = serve.call_args.args[0]
        self.assertEqual(served_args.port, 0)
        self.assertEqual(served_args.history_limit, 3)

    def test_supervisor_service_announces_policy_and_closes_cleanly(self) -> None:
        supervisor = FakeSupervisor()
        args = argparse.Namespace(
            poll_interval=1.5,
            max_workers=3,
            max_discoveries_per_tick=48,
            action_lease_seconds=45,
            run_timeout=90.0,
            action_timeout=None,
            log_level="INFO",
        )
        control = FakeControlPlane()
        stdout = io.StringIO()
        with (
            mock.patch(
                "magic_glass_box.cli.Supervisor", return_value=supervisor
            ) as supervisor_type,
            mock.patch(
                "magic_glass_box.cli._build_workflow_director"
            ) as build_workflow_director,
            mock.patch(
                "magic_glass_box.cli.DiscoveryDirector"
            ) as discovery_director_type,
            mock.patch(
                "magic_glass_box.cli.AdvisoryDirector"
            ) as advisory_director_type,
            mock.patch("magic_glass_box.cli.logging.basicConfig") as configure_logs,
            redirect_stdout(stdout),
        ):
            status = _serve_supervisor(args, control, FakeRunCoordinator())

        self.assertEqual(status, 0)
        self.assertEqual(supervisor.run_calls, 1)
        self.assertEqual(supervisor.close_calls, [True])
        self.assertEqual(
            json.loads(stdout.getvalue()),
            {
                "action_lease_seconds": 45,
                "action_timeout_seconds": 390.0,
                "authority": "explicit_run_policy",
                "max_workers": 3,
                "max_discoveries_per_tick": 48,
                "log_level": "INFO",
                "poll_interval_seconds": 1.5,
                "supervisor_id": "supervisor-test",
            },
        )
        configure_logs.assert_called_once_with(
            level=mock.ANY,
            format="%(asctime)s %(levelname)s %(name)s %(message)s",
        )
        supervisor_type.assert_called_once_with(
            control.database,
            mock.ANY,
            control,
            workflow_director=build_workflow_director.return_value,
            discovery_director=discovery_director_type.return_value,
            advisory_director=advisory_director_type.return_value,
            poll_interval=1.5,
            max_workers=3,
            max_discoveries_per_tick=48,
            action_lease_seconds=45,
            action_timeout=390.0,
        )
        discovery_director_type.assert_called_once_with(control)
        advisory_director_type.assert_called_once_with(control)

    def test_sigterm_unwinds_a_service_and_restores_the_previous_handler(self) -> None:
        previous = mock.sentinel.previous_handler
        installed: list[Any] = []

        def install(_signal: int, handler: object) -> None:
            installed.append(handler)

        with (
            mock.patch(
                "magic_glass_box.cli.signal.getsignal", return_value=previous
            ) as get_handler,
            mock.patch("magic_glass_box.cli.signal.signal", side_effect=install),
            self.assertRaises(_TerminationRequested),
            _handle_sigterm(),
        ):
            installed[0](signal.SIGTERM, None)

        get_handler.assert_called_once_with(signal.SIGTERM)
        self.assertEqual(len(installed), 2)
        self.assertIs(installed[1], previous)

    def test_supervisor_main_route_builds_one_coordinator(self) -> None:
        control = FakeControlPlane()
        coordinator = FakeRunCoordinator()
        with (
            mock.patch("magic_glass_box.cli.ControlPlane", return_value=control),
            mock.patch(
                "magic_glass_box.cli._build_run_coordinator",
                return_value=coordinator,
            ) as build,
            mock.patch("magic_glass_box.cli._build_result_store") as result_store,
            mock.patch(
                "magic_glass_box.cli._serve_supervisor", return_value=0
            ) as serve,
        ):
            status = main(
                [
                    "--db",
                    str(self.database),
                    "supervisor",
                    "run",
                    "--poll-interval",
                    "0.5",
                    "--max-workers",
                    "2",
                    "--action-lease-seconds",
                    "30",
                    "--run-timeout",
                    "90",
                    "--action-timeout",
                    "120",
                    "--worker-storage-pool",
                    "local-tmpfs",
                    "--allow-unenforced-worker-storage",
                ]
            )

        self.assertEqual(status, 0)
        result_store.assert_called_once_with(control)
        build.assert_called_once_with(
            control,
            run_timeout=90.0,
            result_store=result_store.return_value,
            allow_unenforced_worker_storage=True,
            worker_storage_pool="local-tmpfs",
        )
        serve.assert_called_once_with(mock.ANY, control, coordinator)
        self.assertEqual(serve.call_args.args[0].action_timeout, 120.0)

    def test_supervisor_action_timeout_must_exceed_the_agent_runtime(self) -> None:
        args = argparse.Namespace(
            poll_interval=1.5,
            max_workers=3,
            action_lease_seconds=45,
            run_timeout=90.0,
            action_timeout=90.0,
            log_level="WARNING",
        )

        with self.assertRaisesRegex(InputError, "must exceed --run-timeout"):
            _serve_supervisor(args, FakeControlPlane(), FakeRunCoordinator())

    def test_result_routes_verify_database_binding_before_show_or_apply(self) -> None:
        control = FakeControlPlane()
        result_store = FakeResultStore()
        attempt_id = "att_" + "3" * 32
        cases = (
            (
                ["result", "show", attempt_id],
                (
                    "inspect",
                    {"attempt_id": attempt_id, "expected_digest": "a" * 64},
                ),
                {
                    "attempt_id": attempt_id,
                    "content_sha256": "a" * 64,
                    "operation": "result.show",
                },
            ),
            (
                [
                    "result",
                    "apply",
                    attempt_id,
                    "--repository",
                    str(self.database.parent),
                ],
                (
                    "apply",
                    {
                        "attempt_id": attempt_id,
                        "repository": self.database.parent,
                        "expected_digest": "a" * 64,
                    },
                ),
                {"operation": "result.apply", "attempt_id": attempt_id},
            ),
        )
        for arguments, expected_call, expected_output in cases:
            with self.subTest(arguments=arguments):
                stdout = io.StringIO()
                with (
                    mock.patch(
                        "magic_glass_box.cli.ControlPlane", return_value=control
                    ),
                    mock.patch(
                        "magic_glass_box.cli._build_result_store",
                        return_value=result_store,
                    ),
                    redirect_stdout(stdout),
                ):
                    status = main(["--db", str(self.database), *arguments])
                self.assertEqual(status, 0)
                self.assertEqual(result_store.calls[-1], expected_call)
                self.assertEqual(json.loads(stdout.getvalue()), expected_output)
                self.assertEqual(
                    control.database.calls[-1],
                    ("result.show", {"attempt_id": attempt_id}),
                )

    def test_candidate_routes_use_both_verified_object_stores(self) -> None:
        control = FakeControlPlane()
        result_store = FakeResultStore()
        candidate_store = FakeCandidateStore()
        attempt_id = "att_" + "3" * 32
        candidate_id = "cnd_" + "4" * 32
        cases = (
            (
                [
                    "candidate",
                    "create",
                    attempt_id,
                    "--created-by",
                    "operator",
                    "--operation-timeout",
                    "12.5",
                ],
                (
                    "candidate.create",
                    {
                        "attempt_id": attempt_id,
                        "created_by_handle": "operator",
                        "result_store": result_store,
                        "candidate_store": candidate_store,
                    },
                ),
            ),
            (
                ["candidate", "show", candidate_id],
                (
                    "candidate.show",
                    {
                        "candidate_id": candidate_id,
                        "result_store": result_store,
                        "candidate_store": candidate_store,
                    },
                ),
            ),
        )
        for arguments, expected_call in cases:
            with self.subTest(arguments=arguments):
                stdout = io.StringIO()
                with (
                    mock.patch(
                        "magic_glass_box.cli.ControlPlane", return_value=control
                    ),
                    mock.patch(
                        "magic_glass_box.cli._build_result_store",
                        return_value=result_store,
                    ),
                    mock.patch(
                        "magic_glass_box.cli._build_candidate_store",
                        return_value=candidate_store,
                    ) as build_candidate_store,
                    redirect_stdout(stdout),
                ):
                    status = main(["--db", str(self.database), *arguments])
                self.assertEqual(status, 0)
                expected_timeout = 12.5 if arguments[1] == "create" else 60.0
                build_candidate_store.assert_called_once_with(
                    control, timeout=expected_timeout
                )
                self.assertEqual(control.calls[-1], expected_call)
                self.assertEqual(
                    json.loads(stdout.getvalue())["operation"], expected_call[0]
                )

    def test_candidate_list_reads_only_the_durable_ledger(self) -> None:
        control = FakeControlPlane()
        stdout = io.StringIO()
        run_id = "run_" + "5" * 32
        with (
            mock.patch("magic_glass_box.cli.ControlPlane", return_value=control),
            mock.patch(
                "magic_glass_box.cli._build_result_store",
                side_effect=AssertionError("result store should stay cold"),
            ),
            mock.patch(
                "magic_glass_box.cli._build_candidate_store",
                side_effect=AssertionError("candidate cache should stay cold"),
            ),
            redirect_stdout(stdout),
        ):
            status = main(
                [
                    "--db",
                    str(self.database),
                    "candidate",
                    "list",
                    "--run",
                    run_id,
                    "--limit",
                    "12",
                ]
            )

        self.assertEqual(status, 0)
        self.assertEqual(
            control.calls[-1],
            (
                "candidate.list",
                {
                    "project_key": None,
                    "producer_run_id": run_id,
                    "work_thread_id": None,
                    "limit": 12,
                },
            ),
        )
        self.assertEqual(json.loads(stdout.getvalue())["operation"], "candidate.list")

    def test_gate_ledger_read_routes_do_not_open_object_stores(self) -> None:
        control = FakeControlPlane()
        policy_id = "gpl_" + "6" * 32
        candidate_id = "cnd_" + "7" * 32
        cases = (
            (
                ["gate", "policy-show", policy_id],
                ("gate.policy-show", {"policy_id": policy_id}),
            ),
            (
                [
                    "gate",
                    "policy-list",
                    "--candidate",
                    candidate_id,
                    "--limit",
                    "17",
                ],
                (
                    "gate.policy-list",
                    {
                        "candidate_id": candidate_id,
                        "project_key": None,
                        "work_thread_id": None,
                        "limit": 17,
                    },
                ),
            ),
            (
                ["gate", "evidence-list", policy_id, "--limit", "19"],
                (
                    "gate.evidence-list",
                    {"policy_id": policy_id, "limit": 19},
                ),
            ),
            (
                ["gate", "maintainer-list", policy_id, "--limit", "23"],
                (
                    "gate.maintainer-list",
                    {"policy_id": policy_id, "limit": 23},
                ),
            ),
            (
                ["gate", "readiness", policy_id],
                ("gate.readiness", {"policy_id": policy_id}),
            ),
        )
        for arguments, expected in cases:
            with self.subTest(arguments=arguments):
                stdout = io.StringIO()
                with (
                    mock.patch(
                        "magic_glass_box.cli.ControlPlane", return_value=control
                    ),
                    mock.patch(
                        "magic_glass_box.cli._build_result_store",
                        side_effect=AssertionError("result store should stay cold"),
                    ),
                    mock.patch(
                        "magic_glass_box.cli._build_candidate_store",
                        side_effect=AssertionError("candidate store should stay cold"),
                    ),
                    mock.patch(
                        "magic_glass_box.cli.DockerCLI",
                        side_effect=AssertionError("Docker should stay cold"),
                    ),
                    redirect_stdout(stdout),
                ):
                    status = main(["--db", str(self.database), *arguments])
                self.assertEqual(status, 0)
                self.assertEqual(control.calls[-1], expected)
                self.assertEqual(
                    json.loads(stdout.getvalue())["operation"], expected[0]
                )

    def test_gate_policy_create_and_evidence_write_routes_wire_authority(self) -> None:
        control = FakeControlPlane()
        candidate_id = "cnd_" + "7" * 32
        policy_id = "gpl_" + "8" * 32
        reviewer_attempt = "att_" + "9" * 32
        policy_path = Path(self.temporary.name) / "gate-policy.json"
        policy_document = {
            "schema_version": 1,
            "review_separation": "different_profile_and_identity",
            "validations": [
                {
                    "name": "unit",
                    "image": "validator:local",
                    "command": ["python", "-m", "unittest"],
                }
            ],
        }
        policy_path.write_text(json.dumps(policy_document), encoding="utf-8")
        image_engine = mock.Mock()

        stdout = io.StringIO()
        with (
            mock.patch("magic_glass_box.cli.ControlPlane", return_value=control),
            mock.patch("magic_glass_box.cli.DockerCLI", return_value=image_engine),
            redirect_stdout(stdout),
        ):
            status = main(
                [
                    "--db",
                    str(self.database),
                    "gate",
                    "policy-create",
                    candidate_id,
                    "--policy",
                    str(policy_path),
                    "--created-by",
                    "operator",
                ]
            )
            _, routed_arguments = control.calls[-1]
            resolved = routed_arguments["image_resolver"]("validator:local")
        self.assertEqual(status, 0)
        operation, arguments = control.calls[-1]
        self.assertEqual(operation, "gate.policy-create")
        self.assertEqual(arguments["candidate_id"], candidate_id)
        self.assertEqual(arguments["policy"], policy_document)
        self.assertEqual(arguments["created_by_handle"], "operator")
        self.assertIs(resolved, image_engine.inspect_image.return_value)
        image_engine.inspect_image.assert_called_once_with("validator:local")

        stdout = io.StringIO()
        with (
            mock.patch("magic_glass_box.cli.ControlPlane", return_value=control),
            redirect_stdout(stdout),
        ):
            status = main(
                [
                    "--db",
                    str(self.database),
                    "gate",
                    "review-create",
                    policy_id,
                    "--profile",
                    "Reviewer",
                    "--requested-by",
                    "operator",
                    "--expected-policy-revision",
                    "a" * 64,
                ]
            )
        self.assertEqual(status, 0)
        self.assertEqual(
            control.calls[-1],
            (
                "gate.review-create",
                {
                    "policy_id": policy_id,
                    "profile_name": "Reviewer",
                    "requested_by_handle": "operator",
                    "expected_policy_revision": "a" * 64,
                    "krab_session_id": None,
                    "krab_claim_id": None,
                    "supervision_policy": None,
                },
            ),
        )

        maintainer_review = {
            "schema_version": 1,
            "decision": "changes_requested",
            "summary": "Changes requested, not rejected",
            "details": ["Publish the JSON output schema."],
        }
        maintainer_path = Path(self.temporary.name) / "maintainer-review.json"
        maintainer_path.write_text(json.dumps(maintainer_review), encoding="utf-8")
        stdout = io.StringIO()
        with (
            mock.patch("magic_glass_box.cli.ControlPlane", return_value=control),
            redirect_stdout(stdout),
        ):
            status = main(
                [
                    "--db",
                    str(self.database),
                    "gate",
                    "maintainer-record",
                    policy_id,
                    "--review",
                    str(maintainer_path),
                    "--recorded-by",
                    "operator",
                    "--expected-policy-revision",
                    "a" * 64,
                ]
            )
        self.assertEqual(status, 0)
        self.assertEqual(
            control.calls[-1],
            (
                "gate.maintainer-record",
                {
                    "policy_id": policy_id,
                    "review_request": maintainer_review,
                    "recorded_by_handle": "operator",
                    "expected_policy_revision": "a" * 64,
                },
            ),
        )

        stdout = io.StringIO()
        with (
            mock.patch("magic_glass_box.cli.ControlPlane", return_value=control),
            redirect_stdout(stdout),
        ):
            status = main(
                [
                    "--db",
                    str(self.database),
                    "gate",
                    "changes-create",
                    policy_id,
                    "--maintainer-review",
                    "mrv_" + "c" * 32,
                    "--profile",
                    "Producer",
                    "--requested-by",
                    "operator",
                    "--expected-policy-revision",
                    "a" * 64,
                ]
            )
        self.assertEqual(status, 0)
        self.assertEqual(
            control.calls[-1],
            (
                "gate.changes-create",
                {
                    "policy_id": policy_id,
                    "review_evidence_id": None,
                    "review_entry_id": None,
                    "maintainer_review_id": "mrv_" + "c" * 32,
                    "profile_name": "Producer",
                    "requested_by_handle": "operator",
                    "expected_policy_revision": "a" * 64,
                    "krab_session_id": None,
                    "krab_claim_id": None,
                    "supervision_policy": None,
                },
            ),
        )

        stdout = io.StringIO()
        with (
            mock.patch("magic_glass_box.cli.ControlPlane", return_value=control),
            redirect_stdout(stdout),
        ):
            status = main(
                [
                    "--db",
                    str(self.database),
                    "gate",
                    "review-record",
                    policy_id,
                    "--reviewer-attempt",
                    reviewer_attempt,
                    "--outcome",
                    "passed",
                    "--recorded-by",
                    "operator",
                    "--expected-policy-revision",
                    "a" * 64,
                ]
            )
        self.assertEqual(status, 0)
        self.assertEqual(
            control.calls[-1],
            (
                "gate.review-record",
                {
                    "policy_id": policy_id,
                    "reviewer_attempt_id": reviewer_attempt,
                    "outcome": "passed",
                    "recorded_by_handle": "operator",
                    "expected_policy_revision": "a" * 64,
                },
            ),
        )

        stdout = io.StringIO()
        with (
            mock.patch("magic_glass_box.cli.ControlPlane", return_value=control),
            redirect_stdout(stdout),
        ):
            status = main(
                [
                    "--db",
                    str(self.database),
                    "gate",
                    "changes-create",
                    policy_id,
                    "--review-evidence",
                    "gev_" + "a" * 32,
                    "--review-entry",
                    "wle_" + "b" * 32,
                    "--profile",
                    "Producer",
                    "--requested-by",
                    "operator",
                    "--expected-policy-revision",
                    "a" * 64,
                ]
            )
        self.assertEqual(status, 0)
        self.assertEqual(
            control.calls[-1],
            (
                "gate.changes-create",
                {
                    "policy_id": policy_id,
                    "review_evidence_id": "gev_" + "a" * 32,
                    "review_entry_id": "wle_" + "b" * 32,
                    "maintainer_review_id": None,
                    "profile_name": "Producer",
                    "requested_by_handle": "operator",
                    "expected_policy_revision": "a" * 64,
                    "krab_session_id": None,
                    "krab_claim_id": None,
                    "supervision_policy": None,
                },
            ),
        )

    def test_integration_ledger_routes_stay_off_object_stores(self) -> None:
        control = FakeControlPlane()
        queue_id = "iqm_" + "1" * 32
        policy_id = "gpl_" + "2" * 32
        fold_id = "ifd_" + "3" * 32
        dependency_id = "ldp_" + "4" * 32
        plan_id = "lpl_" + "5" * 32
        provider_landing_id = "plr_" + "9" * 32
        receipt_path = Path(self.temporary.name) / "receipt.json"
        receipt_document = {
            "schema_version": 1,
            "plan_id": plan_id,
            "request_sha256": "6" * 64,
            "nonce": "7" * 64,
            "outcome": "landed",
            "observed_revision": "8" * 40,
        }
        receipt_path.write_text(json.dumps(receipt_document), encoding="utf-8")
        cases = (
            (
                [
                    "integration",
                    "dependency-add",
                    "wi-dependent",
                    "wi-prerequisite",
                    "--created-by",
                    "operator",
                ],
                (
                    "integration.dependency-add",
                    {
                        "dependent_work_item_id": "wi-dependent",
                        "prerequisite_work_item_id": "wi-prerequisite",
                        "created_by_handle": "operator",
                    },
                ),
            ),
            (
                [
                    "integration",
                    "dependency-remove",
                    dependency_id,
                    "--expected-version",
                    "2",
                    "--removed-by",
                    "operator",
                ],
                (
                    "integration.dependency-remove",
                    {
                        "dependency_id": dependency_id,
                        "expected_version": 2,
                        "removed_by_handle": "operator",
                    },
                ),
            ),
            (
                [
                    "integration",
                    "dependency-list",
                    "--project",
                    "project",
                    "--active-only",
                    "--limit",
                    "12",
                ],
                (
                    "integration.dependency-list",
                    {"project_key": "project", "active_only": True, "limit": 12},
                ),
            ),
            (
                ["integration", "enqueue", policy_id, "--created-by", "operator"],
                (
                    "integration.enqueue",
                    {"policy_id": policy_id, "created_by_handle": "operator"},
                ),
            ),
            (
                ["integration", "show", queue_id],
                ("integration.show", {"queue_item_id": queue_id}),
            ),
            (
                ["integration", "list", "--project", "project", "--limit", "9"],
                ("integration.list", {"project_key": "project", "limit": 9}),
            ),
            (
                [
                    "integration",
                    "activate",
                    queue_id,
                    "--fold",
                    fold_id,
                    "--policy",
                    policy_id,
                    "--expected-version",
                    "3",
                    "--actor",
                    "operator",
                ],
                (
                    "integration.activate",
                    {
                        "queue_item_id": queue_id,
                        "fold_id": fold_id,
                        "policy_id": policy_id,
                        "expected_version": 3,
                        "actor_handle": "operator",
                    },
                ),
            ),
            (
                [
                    "integration",
                    "claim",
                    queue_id,
                    "--owner",
                    "supervisor",
                    "--expected-version",
                    "3",
                    "--lease-seconds",
                    "90",
                ],
                (
                    "integration.claim",
                    {
                        "queue_item_id": queue_id,
                        "owner_id": "supervisor",
                        "expected_version": 3,
                        "lease_seconds": 90,
                    },
                ),
            ),
            (
                [
                    "integration",
                    "release",
                    queue_id,
                    "--owner",
                    "supervisor",
                    "--expected-version",
                    "4",
                ],
                (
                    "integration.release",
                    {
                        "queue_item_id": queue_id,
                        "owner_id": "supervisor",
                        "expected_version": 4,
                    },
                ),
            ),
            (
                [
                    "integration",
                    "cancel",
                    queue_id,
                    "--expected-version",
                    "4",
                    "--cancelled-by",
                    "operator",
                ],
                (
                    "integration.cancel",
                    {
                        "queue_item_id": queue_id,
                        "expected_version": 4,
                        "cancelled_by_handle": "operator",
                    },
                ),
            ),
            (
                ["integration", "plan-show", plan_id],
                ("integration.plan-show", {"plan_id": plan_id}),
            ),
            (
                [
                    "integration",
                    "plan-reissue",
                    plan_id,
                    "--expected-generation",
                    "1",
                    "--reissued-by",
                    "operator",
                ],
                (
                    "integration.plan-reissue",
                    {
                        "plan_id": plan_id,
                        "expected_generation": 1,
                        "reissued_by_handle": "operator",
                    },
                ),
            ),
            (
                [
                    "integration",
                    "receipt",
                    "--document",
                    str(receipt_path),
                    "--recorded-by",
                    "operator",
                ],
                (
                    "integration.receipt",
                    {
                        "request": receipt_document,
                        "recorded_by_handle": "operator",
                    },
                ),
            ),
            (
                [
                    "integration",
                    "provider-issue",
                    queue_id,
                    "--owner",
                    "supervisor",
                    "--expected-version",
                    "4",
                    "--resource-id",
                    "42",
                    "--merge-method",
                    "squash",
                    "--issued-by",
                    "operator",
                ],
                (
                    "integration.provider-issue",
                    {
                        "queue_item_id": queue_id,
                        "owner_id": "supervisor",
                        "expected_version": 4,
                        "resource_id": "42",
                        "merge_method": "squash",
                        "issued_by_handle": "operator",
                    },
                ),
            ),
            (
                ["integration", "provider-show", provider_landing_id],
                (
                    "integration.provider-show",
                    {"provider_landing_id": provider_landing_id},
                ),
            ),
            (
                [
                    "integration",
                    "provider-execute",
                    provider_landing_id,
                    "--owner",
                    "supervisor",
                    "--settled-by",
                    "operator",
                ],
                (
                    "integration.provider-execute",
                    {
                        "provider_landing_id": provider_landing_id,
                        "owner_id": "supervisor",
                        "settled_by_handle": "operator",
                    },
                ),
            ),
            (
                [
                    "integration",
                    "provider-settle",
                    provider_landing_id,
                    "--settled-by",
                    "operator",
                ],
                (
                    "integration.provider-settle",
                    {
                        "provider_landing_id": provider_landing_id,
                        "settled_by_handle": "operator",
                    },
                ),
            ),
        )
        for arguments, expected in cases:
            with self.subTest(arguments=arguments):
                stdout = io.StringIO()
                with (
                    mock.patch(
                        "magic_glass_box.cli.ControlPlane", return_value=control
                    ),
                    mock.patch(
                        "magic_glass_box.cli._build_result_store",
                        side_effect=AssertionError("result store should stay cold"),
                    ),
                    mock.patch(
                        "magic_glass_box.cli._build_candidate_store",
                        side_effect=AssertionError("candidate store should stay cold"),
                    ),
                    redirect_stdout(stdout),
                ):
                    status = main(["--db", str(self.database), *arguments])
                self.assertEqual(status, 0)
                self.assertEqual(control.calls[-1], expected)
                self.assertEqual(
                    json.loads(stdout.getvalue())["operation"], expected[0]
                )

    def test_integration_refold_and_plan_routes_open_both_object_stores(self) -> None:
        control = FakeControlPlane()
        result_store = FakeResultStore()
        candidate_store = FakeCandidateStore()
        queue_id = "iqm_" + "1" * 32
        cases = (
            (
                [
                    "integration",
                    "refold",
                    queue_id,
                    "--expected-version",
                    "7",
                    "--created-by",
                    "operator",
                    "--operation-timeout",
                    "12.5",
                ],
                (
                    "integration.refold",
                    {
                        "queue_item_id": queue_id,
                        "expected_version": 7,
                        "created_by_handle": "operator",
                        "result_store": result_store,
                        "candidate_store": candidate_store,
                    },
                ),
            ),
            (
                [
                    "integration",
                    "plan",
                    queue_id,
                    "--owner",
                    "supervisor",
                    "--expected-version",
                    "8",
                    "--remote",
                    "upstream",
                    "--issued-by",
                    "operator",
                ],
                (
                    "integration.plan",
                    {
                        "queue_item_id": queue_id,
                        "owner_id": "supervisor",
                        "expected_version": 8,
                        "remote": "upstream",
                        "issued_by_handle": "operator",
                        "result_store": result_store,
                        "candidate_store": candidate_store,
                    },
                ),
            ),
        )
        for arguments, expected in cases:
            with self.subTest(arguments=arguments):
                stdout = io.StringIO()
                with (
                    mock.patch(
                        "magic_glass_box.cli.ControlPlane", return_value=control
                    ),
                    mock.patch(
                        "magic_glass_box.cli._build_result_store",
                        return_value=result_store,
                    ),
                    mock.patch(
                        "magic_glass_box.cli._build_candidate_store",
                        return_value=candidate_store,
                    ) as build_candidate_store,
                    redirect_stdout(stdout),
                ):
                    status = main(["--db", str(self.database), *arguments])
                self.assertEqual(status, 0)
                timeout = 12.5 if arguments[1] == "refold" else 60.0
                build_candidate_store.assert_called_once_with(control, timeout=timeout)
                self.assertEqual(control.calls[-1], expected)
                self.assertEqual(
                    json.loads(stdout.getvalue())["operation"], expected[0]
                )

    def test_review_only_gate_policy_does_not_require_a_docker_client(self) -> None:
        control = FakeControlPlane()
        policy_path = Path(self.temporary.name) / "review-policy.json"
        policy_path.write_text(
            json.dumps(
                {
                    "schema_version": 1,
                    "review_separation": "different_profile",
                    "validations": [],
                }
            ),
            encoding="utf-8",
        )

        with (
            mock.patch("magic_glass_box.cli.ControlPlane", return_value=control),
            mock.patch(
                "magic_glass_box.cli.DockerCLI",
                side_effect=AssertionError("Docker must remain cold"),
            ),
            redirect_stdout(io.StringIO()),
        ):
            status = main(
                [
                    "--db",
                    str(self.database),
                    "gate",
                    "policy-create",
                    "cnd_" + "7" * 32,
                    "--policy",
                    str(policy_path),
                    "--created-by",
                    "operator",
                ]
            )

        self.assertEqual(status, 0)

    def test_gate_validation_route_builds_only_the_required_runtime(self) -> None:
        control = FakeControlPlane()
        result_store = FakeResultStore()
        candidate_store = FakeCandidateStore()
        executor = object()
        engine = object()
        policy_id = "gpl_" + "8" * 32
        stdout = io.StringIO()
        with (
            mock.patch("magic_glass_box.cli.ControlPlane", return_value=control),
            mock.patch(
                "magic_glass_box.cli._build_result_store",
                return_value=result_store,
            ),
            mock.patch(
                "magic_glass_box.cli._build_candidate_store",
                return_value=candidate_store,
            ) as build_candidate_store,
            mock.patch("magic_glass_box.cli.DockerCLI", return_value=engine) as docker,
            mock.patch(
                "magic_glass_box.cli.DockerExecutor", return_value=executor
            ) as executor_type,
            redirect_stdout(stdout),
        ):
            status = main(
                [
                    "--db",
                    str(self.database),
                    "gate",
                    "validate",
                    policy_id,
                    "unit",
                    "--recorded-by",
                    "operator",
                    "--expected-policy-revision",
                    "b" * 64,
                    "--run-timeout",
                    "75",
                    "--operation-timeout",
                    "11",
                ]
            )

        self.assertEqual(status, 0)
        docker.assert_called_once_with(run_timeout=75.0)
        executor_type.assert_called_once_with(engine)
        build_candidate_store.assert_called_once_with(control, timeout=11.0)
        self.assertEqual(
            control.calls[-1],
            (
                "gate.validate",
                {
                    "policy_id": policy_id,
                    "validation_name": "unit",
                    "recorded_by_handle": "operator",
                    "expected_policy_revision": "b" * 64,
                    "result_store": result_store,
                    "candidate_store": candidate_store,
                    "executor": executor,
                },
            ),
        )

    def test_run_coordinator_builder_wires_the_run_scoped_gateway(self) -> None:
        control = mock.Mock()
        control.database.path = self.database
        workspace = object()
        executor = object()
        gateway = object()
        result_store = object()
        candidate_store = object()
        candidate_workspaces = object()
        coordinator = object()
        runtime_root = Path(self.temporary.name) / "runtime"
        with (
            mock.patch("magic_glass_box.cli.GitSnapshotter", return_value="git"),
            mock.patch(
                "magic_glass_box.cli.WorkspaceManager", return_value=workspace
            ) as workspace_type,
            mock.patch(
                "magic_glass_box.cli.DockerCLI", return_value="docker"
            ) as docker_type,
            mock.patch(
                "magic_glass_box.cli.DockerExecutor", return_value=executor
            ) as executor_type,
            mock.patch(
                "magic_glass_box.cli.default_gateway_root",
                return_value=runtime_root,
            ) as gateway_root,
            mock.patch(
                "magic_glass_box.cli.FileGatewayManager", return_value=gateway
            ) as gateway_type,
            mock.patch(
                "magic_glass_box.cli._build_candidate_store",
                return_value=candidate_store,
            ) as candidate_store_builder,
            mock.patch(
                "magic_glass_box.cli.CandidateReviewWorkspaces",
                return_value=candidate_workspaces,
            ) as candidate_workspace_type,
            mock.patch(
                "magic_glass_box.cli.RunCoordinator", return_value=coordinator
            ) as coordinator_type,
            mock.patch(
                "magic_glass_box.cli.WorkerStorageLifecycle",
                return_value="storage-lifecycle",
            ) as storage_lifecycle_type,
        ):
            result = _build_run_coordinator(
                control,
                run_timeout=90,
                result_store=result_store,
                allow_unenforced_worker_storage=True,
                worker_storage_pool="local-tmpfs",
            )

        self.assertIs(result, coordinator)
        workspace_type.assert_called_once_with(
            self.database.parent / "workspaces", "git"
        )
        docker_type.assert_called_once_with(run_timeout=90)
        executor_type.assert_called_once_with(
            "docker", allow_unenforced_worker_storage=True
        )
        gateway_root.assert_called_once_with(self.database)
        gateway_type.assert_called_once_with(runtime_root, control)
        candidate_store_builder.assert_called_once_with(control)
        candidate_workspace_type.assert_called_once_with(
            control.database,
            workspace,
            result_store,
            candidate_store,
        )
        storage_lifecycle_type.assert_called_once_with(
            control.database,
            pool_name="local-tmpfs",
        )
        coordinator_type.assert_called_once_with(
            control.database,
            executor,
            workspace,
            gateway,
            result_store,
            candidate_workspaces=candidate_workspaces,
            worker_storage_lifecycle="storage-lifecycle",
        )

    def test_emit_has_stable_readable_json(self) -> None:
        output = io.StringIO()
        _emit({"z": "å", "a": 1}, stream=output)
        self.assertEqual(output.getvalue(), '{\n  "a": 1,\n  "z": "å"\n}\n')

    def test_json_input_rejects_empty_duplicate_and_non_object_documents(self) -> None:
        path = Path(self.temporary.name) / "input.json"
        for raw, message in (
            (b"", "between 1 byte"),
            (b'{"a":1,"a":2}', "duplicate JSON key"),
            (b"[]", "must contain an object"),
            (b"{", "malformed JSON"),
            (b'"\xff"', "UTF-8"),
            (b'{"number":NaN}', "invalid JSON number"),
        ):
            with self.subTest(message=message):
                path.write_bytes(raw)
                with self.assertRaisesRegex(InputError, message):
                    _json_file(path)

    def test_json_input_preserves_unicode_and_accepts_exact_size_limit(self) -> None:
        path = Path(self.temporary.name) / "input.json"
        prefix = '{"value":"å'.encode()
        suffix = b'"}'
        raw = prefix + (b"x" * (1024 * 1024 - len(prefix) - len(suffix))) + suffix
        path.write_bytes(raw)
        value = _json_file(path)
        self.assertTrue(value["value"].startswith("å"))
        self.assertEqual(len(raw), 1024 * 1024)

    def test_json_input_reads_at_most_one_byte_past_the_limit(self) -> None:
        path = Path(self.temporary.name) / "input.json"
        reader = mock.MagicMock()
        reader.__enter__.return_value = reader
        reader.read.return_value = b" " * (1024 * 1024 + 1)

        with (
            mock.patch.object(Path, "open", return_value=reader) as opened,
            self.assertRaisesRegex(InputError, "1 MiB"),
        ):
            _json_file(path)

        opened.assert_called_once_with(mode="rb")
        reader.read.assert_called_once_with(1024 * 1024 + 1)

    def test_json_input_rejects_missing_and_oversized_files(self) -> None:
        missing = Path(self.temporary.name) / "missing.json"
        with self.assertRaisesRegex(InputError, "cannot read"):
            _json_file(missing)
        oversized = Path(self.temporary.name) / "oversized.json"
        oversized.write_bytes(b" " * (1024 * 1024 + 1))
        with self.assertRaisesRegex(InputError, "1 MiB"):
            _json_file(oversized)

    def test_inference_connector_commands_create_credentialless_authority(self) -> None:
        connector_path = Path(self.temporary.name) / "connector.json"
        connector_path.write_text(
            json.dumps(
                {
                    "schema_version": 1,
                    "connector_protocol_version": 1,
                    "deployment_sha256": "a" * 64,
                    "transport": {
                        "kind": "unix",
                        "socket_path": str(
                            Path(self.temporary.name) / "openai-sidecar.sock"
                        ),
                    },
                    "routes": [
                        {
                            "name": "chatgpt-main",
                            "provider": "openai",
                            "protocol": "openai-responses",
                            "models": ["gpt-test"],
                            "credential_scope_sha256": "b" * 64,
                        }
                    ],
                    "request_bytes": 32768,
                    "response_bytes": 65536,
                    "timeout_ms": 30000,
                    "max_concurrency": 2,
                }
            ),
            encoding="utf-8",
        )
        grant_path = Path(self.temporary.name) / "connector-grant.json"
        grant_path.write_text(
            json.dumps(
                {
                    "schema_version": 1,
                    "connector_name": "openai-personal",
                    "deployment_sha256": "a" * 64,
                    "route": "chatgpt-main",
                    "credential_scope_sha256": "b" * 64,
                    "provider": "openai",
                    "protocol": "openai-responses",
                    "model": "gpt-test",
                    "request_bytes": 16384,
                    "response_bytes": 32768,
                    "timeout_ms": 10000,
                    "max_concurrency": 1,
                }
            ),
            encoding="utf-8",
        )
        self.assertEqual(self.invoke("init")[0], 0)
        self.assertEqual(
            self.invoke("user", "add", "operator", "--display-name", "Local Operator")[
                0
            ],
            0,
        )

        status, connector, error = self.invoke(
            "inference-connector",
            "register",
            "openai-personal",
            "--spec",
            str(connector_path),
            "--created-by",
            "operator",
        )
        self.assertEqual((status, error), (0, ""))
        self.assertEqual(connector["state"], "active")

        status, grant, error = self.invoke(
            "provider",
            "connector-add",
            "openai-main",
            "--policy",
            str(grant_path),
            "--created-by",
            "operator",
        )
        self.assertEqual((status, error), (0, ""))
        self.assertEqual(grant["grant_kind"], "connector")
        self.assertNotIn("credential_ref", grant)

        status, connectors, error = self.invoke("inference-connector", "list")
        self.assertEqual((status, error), (0, ""))
        self.assertEqual([item["name"] for item in connectors], ["openai-personal"])

        status, shown, error = self.invoke(
            "inference-connector", "show", "openai-personal"
        )
        self.assertEqual((status, error), (0, ""))
        self.assertEqual(shown, connector)

        status, revoked, error = self.invoke(
            "inference-connector",
            "revoke",
            "openai-personal",
            "--expected-version",
            "1",
            "--revoked-by",
            "operator",
        )
        self.assertEqual((status, error), (0, ""))
        self.assertEqual(revoked["state"], "revoked")

    def test_worker_storage_commands_manage_bounded_pool_authority(self) -> None:
        self.assertEqual(self.invoke("init")[0], 0)
        self.assertEqual(
            self.invoke("user", "add", "operator", "--display-name", "Operator")[0],
            0,
        )

        status, pool, error = self.invoke(
            "worker-storage",
            "pool-add",
            "local-tmpfs",
            "--backend",
            "docker_tmpfs_v1",
            "--capacity-bytes",
            str(512 * 1024 * 1024),
            "--capacity-inodes",
            "32768",
            "--created-by",
            "operator",
        )
        self.assertEqual((status, error), (0, ""))
        self.assertEqual(pool["state"], "active")
        self.assertEqual(pool["reserved_bytes"], 0)

        status, shown, error = self.invoke("worker-storage", "pool-show", "local-tmpfs")
        self.assertEqual((status, error), (0, ""))
        self.assertEqual(shown, pool)
        status, pools, error = self.invoke("worker-storage", "pool-list")
        self.assertEqual((status, error), (0, ""))
        self.assertEqual([item["name"] for item in pools], ["local-tmpfs"])

        status, revoked, error = self.invoke(
            "worker-storage",
            "pool-revoke",
            "local-tmpfs",
            "--expected-version",
            "1",
            "--revoked-by",
            "operator",
        )
        self.assertEqual((status, error), (0, ""))
        self.assertEqual(revoked["state"], "revoked")
        self.assertEqual(revoked["version"], 2)

        status, _result, error = self.invoke(
            "worker-storage",
            "pool-add",
            "too-small",
            "--backend",
            "docker_tmpfs_v1",
            "--capacity-bytes",
            "1024",
            "--capacity-inodes",
            "1",
            "--created-by",
            "operator",
        )
        self.assertEqual(status, 2)
        self.assertIn("capacity_bytes", error)

    def test_service_sidecar_commands_manage_durable_operations(self) -> None:
        repository = Path(__file__).resolve().parents[1]
        sidecar_document = json.loads(
            (repository / "examples/service-sidecar.json").read_text()
        )
        sidecar_document["transport"]["socket_path"] = str(
            Path(self.temporary.name) / "service.sock"
        )
        sidecar_path = Path(self.temporary.name) / "service-sidecar.json"
        sidecar_path.write_text(json.dumps(sidecar_document), encoding="utf-8")
        operation_path = repository / "examples/service-operation.json"

        self.assertEqual(self.invoke("init")[0], 0)
        self.assertEqual(
            self.invoke("user", "add", "operator", "--display-name", "Operator")[0],
            0,
        )
        status, sidecar, error = self.invoke(
            "service-sidecar",
            "register",
            "example-sidecar",
            "--spec",
            str(sidecar_path),
            "--created-by",
            "operator",
        )
        self.assertEqual((status, error), (0, ""))
        self.assertEqual(sidecar["state"], "active")

        database = Database(self.database)
        operator = database.get_user("operator")
        instance = database.create_krab_instance("local", "http://localhost:8765")
        database.create_project(
            instance_id=instance["id"],
            krab_project_id="prj_" + "1" * 32,
            krab_project_key="demo-project",
            display_name="Demo Project",
            context=ProjectContext.from_mapping({"purpose": "Prove routing"}),
            created_by=operator["id"],
        )
        status, binding, error = self.invoke(
            "capability",
            "bind",
            "demo-project",
            "change.open",
            "--version",
            "1",
            "--sidecar",
            "example-sidecar",
            "--mapping",
            "primary",
            "--bound-by",
            "operator",
        )
        self.assertEqual((status, error), (0, ""))
        self.assertEqual(binding["state"], "active")
        self.assertEqual(binding["controller"]["sidecar_name"], "example-sidecar")

        status, shown_binding, error = self.invoke("capability", "show", binding["id"])
        self.assertEqual((status, error), (0, ""))
        self.assertEqual(shown_binding, binding)
        status, bindings, error = self.invoke(
            "capability", "list", "--project", "demo-project"
        )
        self.assertEqual((status, error), (0, ""))
        self.assertEqual(bindings, [binding])

        status, operation, error = self.invoke(
            "service-sidecar",
            "operation-create",
            "--request",
            str(operation_path),
            "--binding",
            binding["id"],
            "--created-by",
            "operator",
        )
        self.assertEqual((status, error), (0, ""))
        self.assertEqual(operation["state"], "pending")
        self.assertEqual(operation["project_capability_binding_id"], binding["id"])

        status, unbound, error = self.invoke(
            "capability",
            "unbind",
            binding["id"],
            "--expected-version",
            "1",
            "--unbound-by",
            "operator",
        )
        self.assertEqual((status, error), (0, ""))
        self.assertEqual(unbound["state"], "unbound")
        status, bindings, error = self.invoke(
            "capability",
            "list",
            "--project",
            "demo-project",
            "--include-unbound",
        )
        self.assertEqual((status, error), (0, ""))
        self.assertEqual(bindings, [unbound])

        status, shown, error = self.invoke(
            "service-sidecar", "operation-show", operation["id"]
        )
        self.assertEqual((status, error), (0, ""))
        self.assertEqual(shown, operation)
        status, operations, error = self.invoke("service-sidecar", "operation-list")
        self.assertEqual((status, error), (0, ""))
        self.assertEqual([item["id"] for item in operations], [operation["id"]])

        status, revoked, error = self.invoke(
            "service-sidecar",
            "revoke",
            "example-sidecar",
            "--expected-version",
            "1",
            "--revoked-by",
            "operator",
        )
        self.assertEqual((status, error), (0, ""))
        self.assertEqual(revoked["state"], "revoked")


if __name__ == "__main__":
    unittest.main()
