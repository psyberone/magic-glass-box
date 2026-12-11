from __future__ import annotations

import os
import sqlite3
import tempfile
import unittest
from contextlib import contextmanager
from pathlib import Path
from unittest import mock

from magic_glass_box.db import (
    SCHEMA_V56,
    SCHEMA_VERSION,
    ConcurrentUpdateError,
    ConflictError,
    Database,
    NotFoundError,
)
from magic_glass_box.domain import (
    AgentProfileSpec,
    ProjectContext,
    ValidationError,
    WorkItemEnvelope,
    canonical_json,
    content_sha256,
)
from magic_glass_box.krab import KrabIdentity
from magic_glass_box.work_planning import (
    MAX_WORK_PLAN_BYTES,
    WorkPlan,
    WorkPlanDisposition,
    WorkReadinessAssessment,
)
from magic_glass_box.workflows import (
    IMPLEMENTATION_TEMPLATE_ID,
    IMPLEMENTATION_TEMPLATE_REVISION,
    WorkflowConfigurationSpec,
)


def readiness(
    verdict: str = "work_ready",
) -> WorkReadinessAssessment:
    return WorkReadinessAssessment.from_mapping(
        {
            "schema_version": 1,
            "verdict": verdict,
            "rationale": (
                "The brief, acceptance evidence, and boundaries are sufficient."
                if verdict == "work_ready"
                else "The desired behavior is not yet distinguishable from failure."
            ),
            "missing_information": (
                []
                if verdict == "work_ready"
                else ["Define the observable failure behavior."]
            ),
        }
    )


def plan(*, revision: int = 1) -> WorkPlan:
    return WorkPlan.from_mapping(
        {
            "schema_version": 1,
            "scope": [f"Implement the bounded health contract, revision {revision}."],
            "exclusions": ["Do not add forge synchronization."],
            "intended_changes": ["Add the command and its documented JSON schema."],
            "affected_components": ["The bounded health CLI and schema catalog."],
            "red_tests": ["First prove the missing command fails its contract test."],
            "happy_path_checks": ["Probe a healthy loopback daemon."],
            "sad_path_checks": ["Reject an oversized health response."],
            "required_evidence": ["Focused tests and a live loopback probe."],
            "dependencies": [],
            "sequencing": ["Publish the schema before exposing JSON output."],
            "risks": ["A probe could accidentally be described as readiness."],
            "assumptions": ["The existing health endpoint remains loopback-only."],
            "unresolved_questions": [],
            "external_effects": [],
        }
    )


class _FailAfterStatement:
    def __init__(self, connection: sqlite3.Connection, fragment: str):
        self._connection = connection
        self._fragment = fragment
        self._failed = False

    def execute(self, statement: str, parameters: object = ()) -> sqlite3.Cursor:
        cursor = self._connection.execute(statement, parameters)
        if not self._failed and self._fragment in statement:
            self._failed = True
            raise RuntimeError(f"injected failure after {self._fragment}")
        return cursor

    def __getattr__(self, name: str) -> object:
        return getattr(self._connection, name)


@contextmanager
def fail_after_statement(database: Database, fragment: str) -> object:
    connection = database.connect()
    try:
        yield _FailAfterStatement(connection, fragment)
    finally:
        connection.close()


def disposition(decision: str = "approved") -> WorkPlanDisposition:
    return WorkPlanDisposition.from_mapping(
        {
            "schema_version": 1,
            "decision": decision,
            "summary": (
                "The exact plan is approved."
                if decision == "approved"
                else "Keep the liveness claim honest."
            ),
            "details": (
                []
                if decision == "approved"
                else ["Name the command a liveness probe in every surface."]
            ),
        }
    )


class WorkPlanningContractTests(unittest.TestCase):
    def test_readiness_contract_is_bounded_and_semantic(self) -> None:
        ready = readiness()
        refinement = readiness("needs_refinement")

        self.assertEqual(ready.verdict.value, "work_ready")
        self.assertEqual(
            ready.rationale,
            "The brief, acceptance evidence, and boundaries are sufficient.",
        )
        self.assertIsInstance(ready.missing_information, tuple)
        self.assertEqual(
            refinement.missing_information[0], "Define the observable failure behavior."
        )
        self.assertEqual(len(ready.digest), 64)
        self.assertEqual(WorkReadinessAssessment.from_mapping(ready.to_dict()), ready)

        for value, message in (
            ({**ready.to_dict(), "unknown": True}, "unknown fields"),
            ({**ready.to_dict(), "verdict": "maybe"}, "verdict"),
            ({**ready.to_dict(), "missing_information": ["missing"]}, "work_ready"),
            ({**refinement.to_dict(), "missing_information": []}, "needs_refinement"),
            ({**ready.to_dict(), "rationale": "x" * 8193}, "8192"),
        ):
            with (
                self.subTest(message=message),
                self.assertRaisesRegex(ValidationError, message),
            ):
                WorkReadinessAssessment.from_mapping(value)

        for value, message in (
            (
                {
                    **refinement.to_dict(),
                    "missing_information": [f"missing-{index}" for index in range(33)],
                },
                "32",
            ),
            (
                {
                    **refinement.to_dict(),
                    "missing_information": ["x" * 2049],
                },
                "2048",
            ),
        ):
            with (
                self.subTest(message=message),
                self.assertRaisesRegex(ValidationError, message),
            ):
                WorkReadinessAssessment.from_mapping(value)

    def test_plan_and_disposition_contracts_reject_ambiguous_authority(self) -> None:
        value = plan()
        self.assertEqual(WorkPlan.from_mapping(value.to_dict()), value)
        self.assertEqual(len(value.digest), 64)
        self.assertIsInstance(value.scope, tuple)

        for field in (
            "scope",
            "intended_changes",
            "affected_components",
            "red_tests",
            "happy_path_checks",
            "sad_path_checks",
            "required_evidence",
            "sequencing",
        ):
            with (
                self.subTest(field=field),
                self.assertRaisesRegex(ValidationError, field),
            ):
                WorkPlan.from_mapping({**value.to_dict(), field: []})

        with self.assertRaisesRegex(ValidationError, "actionable"):
            WorkPlanDisposition.from_mapping(
                {**disposition("changes_requested").to_dict(), "details": []}
            )
        with self.assertRaisesRegex(ValidationError, "decision"):
            WorkPlanDisposition.from_mapping(
                {**disposition().to_dict(), "decision": "rejected"}
            )

        approved = disposition()
        self.assertEqual(
            approved.to_dict(),
            {
                "schema_version": 1,
                "decision": "approved",
                "summary": "The exact plan is approved.",
                "details": [],
            },
        )
        self.assertIsInstance(approved.details, tuple)

        for document, message in (
            (None, "object"),
            ({"schema_version": 1}, "missing fields"),
            ({**value.to_dict(), "scope": ["same", "same"]}, "unique"),
            ({**value.to_dict(), "risks": "not-a-list"}, "list"),
            ({**value.to_dict(), "assumptions": [" "]}, "blank"),
        ):
            with (
                self.subTest(message=message),
                self.assertRaisesRegex(ValidationError, message),
            ):
                WorkPlan.from_mapping(document)  # type: ignore[arg-type]

        for document, message in (
            (
                {**value.to_dict(), "risks": [f"risk-{index}" for index in range(65)]},
                "64",
            ),
            ({**value.to_dict(), "risks": ["x" * 4097]}, "4096"),
        ):
            with (
                self.subTest(message=message),
                self.assertRaisesRegex(ValidationError, message),
            ):
                WorkPlan.from_mapping(document)

        for document, message in (
            ({**approved.to_dict(), "summary": "x" * 8193}, "8192"),
            (
                {
                    **approved.to_dict(),
                    "details": [f"detail-{index}" for index in range(33)],
                },
                "32",
            ),
            ({**approved.to_dict(), "details": ["x" * 2049]}, "2048"),
        ):
            with (
                self.subTest(message=message),
                self.assertRaisesRegex(ValidationError, message),
            ):
                WorkPlanDisposition.from_mapping(document)

    def test_plan_contract_enforces_the_exact_utf8_byte_ceiling(self) -> None:
        value = plan().to_dict()
        value["external_effects"] = [f"{index:02d}" + "x" * 4094 for index in range(15)]
        with_empty_tail = {
            **value,
            "external_effects": [*value["external_effects"], ""],
        }
        remaining = MAX_WORK_PLAN_BYTES - len(
            canonical_json(with_empty_tail).encode("utf-8")
        )
        self.assertGreater(remaining, 0)
        self.assertLessEqual(remaining + 1, 4096)

        exact = {
            **value,
            "external_effects": [*value["external_effects"], "z" * remaining],
        }
        oversized = {
            **value,
            "external_effects": [*value["external_effects"], "z" * (remaining + 1)],
        }
        self.assertEqual(
            len(canonical_json(exact).encode("utf-8")), MAX_WORK_PLAN_BYTES
        )
        self.assertEqual(WorkPlan.from_mapping(exact).canonical, canonical_json(exact))
        with self.assertRaisesRegex(ValidationError, str(MAX_WORK_PLAN_BYTES)):
            WorkPlan.from_mapping(oversized)


class WorkPlanningStorageTests(unittest.TestCase):
    SOURCE_REVISION = "a" * 40

    def setUp(self) -> None:
        self.temporary = tempfile.TemporaryDirectory()
        self.addCleanup(self.temporary.cleanup)
        self.database = Database(Path(self.temporary.name) / "control-plane.db")
        self.database.initialize()
        self.operator = self.database.create_user("operator", "Operator")
        self.other = self.database.create_user("other-user", "Other User")
        self.instance = self.database.create_krab_instance(
            "Local Krab", "http://127.0.0.1:8765"
        )
        self.planner_identity = self.identity("planner_bot", "1")
        producer_identity = self.identity("producer_bot", "2")
        reviewer_identity = self.identity("reviewer_bot", "3")
        self.project = self.database.create_project(
            instance_id=self.instance["id"],
            krab_project_id="prj_" + "4" * 32,
            krab_project_key="planning-project",
            display_name="Planning Project",
            context=ProjectContext.from_mapping(
                {
                    "purpose": "Maintain the smallest honest coordination service.",
                    "instructions": ["Use RED-first tests."],
                    "test_commands": [["python", "-m", "unittest"]],
                }
            ),
            created_by=self.operator["id"],
        )
        self.work_item = self.database.import_work_item(
            project_key="planning-project",
            envelope=self.envelope(),
            imported_by=self.operator["id"],
        )
        self.planner = self.profile(
            "Planner", self.planner_identity["id"], workspace_mode="read_only"
        )
        self.profile(
            "Producer", producer_identity["id"], workspace_mode="copy_on_write"
        )
        self.profile("Reviewer", reviewer_identity["id"], workspace_mode="read_only")
        self.configuration = self.database.create_workflow_configuration(
            project_key="planning-project",
            name="default",
            spec=WorkflowConfigurationSpec.from_mapping(
                {
                    "schema_version": 1,
                    "review_separation": "different_profile_and_identity",
                    "maintainer_approval": True,
                    "validations": [],
                    "max_correction_rounds": 3,
                    "landing_mode": "manual",
                }
            ),
            producer_profile_name="Producer",
            reviewer_profile_name="Reviewer",
            created_by=self.operator["id"],
        )
        self.database.set_work_planning_authority(
            project_key="planning-project",
            user_handle="operator",
            can_select=True,
            can_disposition=True,
            expected_version=0,
            changed_by=self.operator["id"],
        )

    def identity(self, handle: str, fill: str) -> dict[str, object]:
        return self.database.store_krab_identity(
            self.instance["id"],
            KrabIdentity("usr_" + fill * 32, handle, 1),
            f"file:/private/{handle}",
        )

    def profile(
        self, name: str, identity_id: str, *, workspace_mode: str
    ) -> dict[str, object]:
        return self.database.create_agent_profile(
            name=name,
            spec=AgentProfileSpec.create(
                image=f"{name.lower()}@sha256:abc",
                command=[name.lower(), "run"],
                workspace_mode=workspace_mode,
                network_mode="none",
            ),
            krab_identity_id=identity_id,
            created_by=self.operator["id"],
        )

    @staticmethod
    def envelope(*, updated: bool = False) -> WorkItemEnvelope:
        return WorkItemEnvelope.from_mapping(
            {
                "schema_version": 1,
                "source": "manual",
                "external_id": "PLAN-1",
                "source_updated_at": (
                    "2026-12-02T13:00:00Z" if updated else "2026-12-02T12:00:00Z"
                ),
                "title": "Add a bounded health probe",
                "brief": (
                    "Add a credential-free liveness probe and document its limits."
                    + (" Include a packaged schema." if updated else "")
                ),
                "acceptance_criteria": [
                    "Human and JSON output succeed against a live loopback daemon.",
                    "Timeout and response-size bounds are enforced by tests.",
                ],
                "constraints": ["Use only the Python standard library."],
            }
        )

    def select(self, **overrides: object) -> dict[str, object]:
        values: dict[str, object] = {
            "project_key": "planning-project",
            "work_item_id": self.work_item["id"],
            "planner_profile_name": "Planner",
            "configuration_name": "default",
            "source_revision": self.SOURCE_REVISION,
            "expected_context_version_id": self.project["context_version_id"],
            "expected_work_item_version_id": self.work_item["work_item_version_id"],
            "expected_thread_generation": 1,
            "expected_thread_version": 1,
            "expected_configuration_version": 1,
            "selected_by": self.operator["id"],
            "idempotency_key": "select-plan-1",
        }
        values.update(overrides)
        return self.database.select_work_item_for_planning(**values)

    def select_for_other_project(self) -> dict[str, object]:
        other_project = self.database.create_project(
            instance_id=self.instance["id"],
            krab_project_id="prj_" + "9" * 32,
            krab_project_key="other-list-project",
            display_name="Other List Project",
            context=ProjectContext.from_mapping(
                {
                    "purpose": "Prove planning reads remain project-local.",
                    "instructions": ["Do not expose another project's selections."],
                }
            ),
            created_by=self.operator["id"],
        )
        other_work_item = self.database.import_work_item(
            project_key="other-list-project",
            envelope=self.envelope(updated=True),
            imported_by=self.operator["id"],
        )
        self.database.create_workflow_configuration(
            project_key="other-list-project",
            name="default",
            spec=WorkflowConfigurationSpec.from_mapping(
                {
                    "schema_version": 1,
                    "review_separation": "different_profile_and_identity",
                    "maintainer_approval": True,
                    "validations": [],
                    "max_correction_rounds": 3,
                    "landing_mode": "manual",
                }
            ),
            producer_profile_name="Producer",
            reviewer_profile_name="Reviewer",
            created_by=self.operator["id"],
        )
        self.database.set_work_planning_authority(
            project_key="other-list-project",
            user_handle="operator",
            can_select=True,
            can_disposition=True,
            expected_version=0,
            changed_by=self.operator["id"],
        )
        return self.database.select_work_item_for_planning(
            project_key="other-list-project",
            work_item_id=other_work_item["id"],
            planner_profile_name="Planner",
            configuration_name="default",
            source_revision="c" * 40,
            expected_context_version_id=other_project["context_version_id"],
            expected_work_item_version_id=other_work_item["work_item_version_id"],
            expected_thread_generation=1,
            expected_thread_version=1,
            expected_configuration_version=1,
            selected_by=self.operator["id"],
            idempotency_key="select-other-list-project",
        )

    def planner_attempt(
        self, *, source_revision: str | None = None
    ) -> tuple[dict[str, object], dict[str, object]]:
        source_revision = source_revision or self.SOURCE_REVISION
        run = self.database.create_run(
            project_key="planning-project",
            profile_name="Planner",
            work_item_id=self.work_item["id"],
            requested_by=self.operator["id"],
            source_revision=source_revision,
        )
        attempt = self.database.begin_run_attempt(
            run["id"],
            runtime_adapter="command",
            owner_id="planning-director",
            expected_run_version=1,
        )
        attempt = self.database.start_run_attempt(
            attempt["id"],
            owner_id="planning-director",
            expected_attempt_version=1,
            expected_run_version=2,
            source_revision=source_revision,
            container_id="planner-container",
            container_name="planner",
            image_id="planner@sha256:abc",
        )
        return self.database.get_run(run["id"]), attempt

    def record_ready(
        self, selection: dict[str, object]
    ) -> tuple[dict[str, object], dict[str, object], dict[str, object]]:
        run, attempt = self.planner_attempt(
            source_revision=str(selection["source_revision"])
        )
        assessment = self.database.record_work_readiness(
            selection["id"],
            assessment=readiness(),
            author_run_id=run["id"],
            author_attempt_id=attempt["id"],
            expected_selection_version=selection["version"],
        )
        return assessment, run, attempt

    def test_authority_is_project_local_versioned_and_required(self) -> None:
        authority = self.database.get_work_planning_authority(
            "planning-project", "operator"
        )
        self.assertEqual(
            set(authority),
            {
                "id",
                "version",
                "can_select",
                "can_disposition",
                "created_at",
                "project_key",
                "user",
                "changed_by",
            },
        )
        self.assertEqual(authority["version"], 1)
        self.assertTrue(authority["can_select"])
        self.assertTrue(authority["can_disposition"])

        with self.assertRaisesRegex(ConflictError, "selection authority"):
            self.select(selected_by=self.other["id"], idempotency_key="other-select")
        with self.assertRaisesRegex(ConcurrentUpdateError, "version"):
            self.database.set_work_planning_authority(
                project_key="planning-project",
                user_handle="operator",
                can_select=False,
                can_disposition=True,
                expected_version=0,
                changed_by=self.operator["id"],
            )

        revised = self.database.set_work_planning_authority(
            project_key="planning-project",
            user_handle="operator",
            can_select=False,
            can_disposition=True,
            expected_version=1,
            changed_by=self.operator["id"],
        )
        self.assertEqual((revised["version"], revised["can_select"]), (2, False))

    def test_revoked_authority_denies_selection_and_disposition(self) -> None:
        selected = self.select()
        _, run, attempt = self.record_ready(selected)
        planned = self.database.record_work_plan(
            selected["id"],
            plan=plan(),
            author_run_id=run["id"],
            author_attempt_id=attempt["id"],
            expected_selection_version=2,
        )
        self.database.set_work_planning_authority(
            project_key="planning-project",
            user_handle="operator",
            can_select=False,
            can_disposition=False,
            expected_version=1,
            changed_by=self.operator["id"],
        )

        with self.assertRaisesRegex(ConflictError, "selection authority"):
            self.select(idempotency_key="selection-after-revocation")
        with self.assertRaisesRegex(ConflictError, "disposition authority"):
            self.database.record_work_plan_disposition(
                selected["id"],
                plan_id=planned["id"],
                plan_sha256=planned["content_sha256"],
                disposition=disposition(),
                expected_selection_version=3,
                recorded_by=self.operator["id"],
            )

    def test_authority_from_another_project_grants_nothing_here(self) -> None:
        self.database.create_project(
            instance_id=self.instance["id"],
            krab_project_id="prj_" + "8" * 32,
            krab_project_key="other-project",
            display_name="Other Project",
            context=ProjectContext.from_mapping(
                {
                    "purpose": "Prove project-local authority.",
                    "instructions": ["Do not borrow authority."],
                }
            ),
            created_by=self.operator["id"],
        )
        self.database.set_work_planning_authority(
            project_key="other-project",
            user_handle="other-user",
            can_select=True,
            can_disposition=True,
            expected_version=0,
            changed_by=self.operator["id"],
        )

        with self.assertRaisesRegex(ConflictError, "project-local.*authority"):
            self.select(
                selected_by=self.other["id"],
                idempotency_key="cross-project-authority",
            )

    def test_public_input_boundaries_fail_before_writing_authority(self) -> None:
        with self.assertRaisesRegex(ValidationError, "boolean"):
            self.database.set_work_planning_authority(
                project_key="planning-project",
                user_handle="other-user",
                can_select=1,  # type: ignore[arg-type]
                can_disposition=False,
                expected_version=0,
                changed_by=self.operator["id"],
            )
        with self.assertRaisesRegex(ValidationError, "non-negative"):
            self.database.set_work_planning_authority(
                project_key="planning-project",
                user_handle="other-user",
                can_select=True,
                can_disposition=False,
                expected_version=-1,
                changed_by=self.operator["id"],
            )
        for overrides, message in (
            ({"source_revision": "HEAD"}, "source_revision"),
            ({"idempotency_key": "spaces are invalid"}, "idempotency_key"),
            ({"expected_thread_generation": 0}, "positive integer"),
            ({"work_item_id": "x" * 65}, "work_item_id"),
            ({"expected_context_version_id": "x" * 65}, "expected_context_version_id"),
            (
                {"expected_work_item_version_id": "x" * 65},
                "expected_work_item_version_id",
            ),
            ({"selected_by": "x" * 65}, "selected_by"),
        ):
            with (
                self.subTest(message=message),
                self.assertRaisesRegex(ValidationError, message),
            ):
                self.select(**overrides)
        with self.assertRaisesRegex(ValidationError, "assessment"):
            self.database.record_work_readiness(
                "wps_" + "a" * 32,
                assessment=object(),  # type: ignore[arg-type]
                author_run_id="run_" + "a" * 32,
                author_attempt_id="att_" + "a" * 32,
                expected_selection_version=1,
            )
        with self.assertRaisesRegex(ValidationError, "plan must"):
            self.database.record_work_plan(
                "wps_" + "a" * 32,
                plan=object(),  # type: ignore[arg-type]
                author_run_id="run_" + "a" * 32,
                author_attempt_id="att_" + "a" * 32,
                expected_selection_version=1,
            )
        with self.assertRaisesRegex(ValidationError, "plan_sha256"):
            self.database.record_work_plan_disposition(
                "wps_" + "a" * 32,
                plan_id="wpl_" + "a" * 32,
                plan_sha256="not-a-digest",
                disposition=disposition(),
                expected_selection_version=1,
                recorded_by=self.operator["id"],
            )
        for field, overrides in (
            ("selection_id", {"selection_id": "x" * 65}),
            ("plan_id", {"plan_id": "x" * 65}),
            ("recorded_by", {"recorded_by": "x" * 65}),
        ):
            values = {
                "selection_id": "wps_" + "a" * 32,
                "plan_id": "wpl_" + "a" * 32,
                "plan_sha256": "a" * 64,
                "disposition": disposition(),
                "expected_selection_version": 1,
                "recorded_by": self.operator["id"],
            }
            values.update(overrides)
            with (
                self.subTest(field=field),
                self.assertRaisesRegex(ValidationError, field),
            ):
                self.database.record_work_plan_disposition(**values)

    def test_authority_lookup_is_explicit_and_identical_write_is_idempotent(
        self,
    ) -> None:
        replay = self.database.set_work_planning_authority(
            project_key="planning-project",
            user_handle="operator",
            can_select=True,
            can_disposition=True,
            expected_version=1,
            changed_by=self.operator["id"],
        )
        self.assertEqual(replay["version"], 1)
        with self.assertRaisesRegex(NotFoundError, "authority not found"):
            self.database.get_work_planning_authority("planning-project", "other-user")

    def test_schema_fifty_seven_migrates_once_and_preserves_prior_state(self) -> None:
        legacy_path = Path(self.temporary.name) / "schema-v56.db"
        timestamp = "2026-12-02T12:00:00.000000+00:00"
        with sqlite3.connect(legacy_path) as connection:
            connection.executescript(SCHEMA_V56)
            connection.execute(
                "INSERT INTO users "
                "(id, handle, display_name, active, created_at, updated_at) "
                "VALUES ('usr_legacy', 'legacy-user', 'Legacy User', 1, ?, ?)",
                (timestamp, timestamp),
            )
            connection.execute(
                "INSERT INTO krab_instances "
                "(id, name, base_url, created_at, updated_at) "
                "VALUES ('krb_legacy', 'Legacy Krab', "
                "'http://127.0.0.1:9876', ?, ?)",
                (timestamp, timestamp),
            )
            connection.execute(
                "INSERT INTO projects "
                "(id, krab_instance_id, krab_project_id, krab_project_key, "
                "display_name, active, created_at, updated_at) VALUES "
                "('prj_legacy', 'krb_legacy', ?, 'legacy-project', "
                "'Legacy Project', 1, ?, ?)",
                ("prj_" + "9" * 32, timestamp, timestamp),
            )
            connection.execute(
                "INSERT INTO project_context_versions "
                "(id, project_id, version, context_json, content_sha256, "
                "created_by, created_at) VALUES "
                "('ctx_legacy', 'prj_legacy', 1, '{}', ?, 'usr_legacy', ?)",
                ("a" * 64, timestamp),
            )
            connection.execute(
                "INSERT INTO work_items "
                "(id, project_id, source, external_id, source_updated_at, "
                "last_imported_by, created_at, updated_at) VALUES "
                "('wki_legacy', 'prj_legacy', 'manual', 'LEGACY-1', ?, "
                "'usr_legacy', ?, ?)",
                (timestamp, timestamp, timestamp),
            )
            connection.execute(
                "INSERT INTO work_item_versions "
                "(id, work_item_id, version, content_json, content_sha256, "
                "source_updated_at, imported_by, created_at) VALUES "
                "('wiv_legacy', 'wki_legacy', 1, '{}', ?, ?, "
                "'usr_legacy', ?)",
                ("b" * 64, timestamp, timestamp),
            )
            connection.execute(
                "INSERT INTO work_threads "
                "(id, work_item_id, generation, state, version, log_sequence, "
                "created_at, updated_at, completed_at) VALUES "
                "('wth_legacy', 'wki_legacy', 1, 'active', 1, 0, ?, ?, NULL)",
                (timestamp, timestamp),
            )
            connection.execute("PRAGMA user_version = 56")
        os.chmod(legacy_path, 0o600)

        migrated = Database(legacy_path)
        first = migrated.initialize()
        second = migrated.initialize()

        self.assertEqual(first, second)
        self.assertEqual(first["schema_version"], SCHEMA_VERSION)
        self.assertEqual(first["counts"]["users"], 1)
        self.assertEqual(first["counts"]["projects"], 1)
        self.assertEqual(first["counts"]["work_items"], 1)
        self.assertEqual(first["counts"]["work_threads"], 1)
        self.assertEqual(first["counts"]["work_planning_selections"], 0)
        with migrated.connect() as connection:
            tables = {
                row[0]
                for row in connection.execute(
                    "SELECT name FROM sqlite_schema WHERE type = 'table'"
                )
            }
        self.assertIn("work_plan_dispositions", tables)

    def test_selection_pins_exact_authority_and_is_idempotent(self) -> None:
        selected = self.select()
        replay = self.select()

        self.assertEqual(replay["id"], selected["id"])
        self.assertTrue(selected["id"].startswith("wps_"))
        self.assertEqual(selected["state"], "selected")
        self.assertEqual(selected["version"], 1)
        self.assertEqual(
            selected["context_version_id"], self.project["context_version_id"]
        )
        self.assertEqual(
            selected["work_item_version_id"], self.work_item["work_item_version_id"]
        )
        self.assertEqual(
            (selected["thread_generation"], selected["thread_version"]), (1, 1)
        )
        self.assertEqual(
            selected["planner_profile_version_id"],
            self.planner["profile_version_id"],
        )
        self.assertEqual(
            selected["configuration_version_id"],
            self.configuration["workflow_configuration_version_id"],
        )
        self.assertEqual(selected["source_revision"], self.SOURCE_REVISION)
        self.assertEqual(
            selected["environment"]["producer_profile_version_id"],
            self.configuration["roles"]["producer"]["profile_version_id"],
        )
        self.assertEqual(len(selected["environment_sha256"]), 64)
        expected_request = {
            "schema_version": 1,
            "project_key": "planning-project",
            "work_item_id": self.work_item["id"],
            "planner_profile_name": "Planner",
            "configuration_name": "default",
            "source_revision": self.SOURCE_REVISION,
            "expected_context_version_id": self.project["context_version_id"],
            "expected_work_item_version_id": self.work_item["work_item_version_id"],
            "expected_thread_generation": 1,
            "expected_thread_version": 1,
            "expected_configuration_version": 1,
        }
        self.assertEqual(selected["request"], expected_request)
        expected_producer = AgentProfileSpec.create(
            image="producer@sha256:abc",
            command=["producer", "run"],
            workspace_mode="copy_on_write",
            network_mode="none",
        )
        expected_environment = {
            "schema_version": 1,
            "configuration_version_id": self.configuration[
                "workflow_configuration_version_id"
            ],
            "configuration_version": 1,
            "configuration_sha256": self.configuration["content_sha256"],
            "template_definition_id": IMPLEMENTATION_TEMPLATE_ID,
            "template_revision": IMPLEMENTATION_TEMPLATE_REVISION,
            "producer_profile_version_id": self.configuration["roles"]["producer"][
                "profile_version_id"
            ],
            "producer_profile_sha256": expected_producer.digest,
            "producer_profile": expected_producer.to_dict(),
        }
        self.assertEqual(selected["environment"], expected_environment)
        self.assertEqual(
            selected["environment_sha256"],
            content_sha256(canonical_json(expected_environment)),
        )
        expected_content = {
            "schema_version": 1,
            "project_id": self.project["id"],
            "work_item_id": self.work_item["id"],
            "work_item_version_id": self.work_item["work_item_version_id"],
            "work_thread_id": selected["work_thread_id"],
            "thread_generation": 1,
            "thread_version": 1,
            "context_version_id": self.project["context_version_id"],
            "planner_profile_version_id": self.planner["profile_version_id"],
            "configuration_version_id": self.configuration[
                "workflow_configuration_version_id"
            ],
            "source_revision": self.SOURCE_REVISION,
            "environment_sha256": selected["environment_sha256"],
            "request": expected_request,
        }
        self.assertEqual(
            selected["content_sha256"], content_sha256(canonical_json(expected_content))
        )
        self.assertEqual(
            selected["events"][0]["metadata"],
            {
                "content_sha256": selected["content_sha256"],
                "environment_sha256": selected["environment_sha256"],
            },
        )

        with self.assertRaisesRegex(ConflictError, "idempotency"):
            self.select(source_revision="b" * 40)
        with self.assertRaisesRegex(ConflictError, f"already exists: {selected['id']}"):
            self.select(idempotency_key="same-exact-selection")
        with self.assertRaisesRegex(ConcurrentUpdateError, "context"):
            self.select(
                expected_context_version_id="ctx_" + "f" * 32,
                idempotency_key="wrong-context",
            )
        with self.assertRaisesRegex(NotFoundError, "active project not found"):
            self.select(
                project_key="missing-project",
                idempotency_key="missing-project",
            )

        with (
            self.database.connect() as connection,
            self.assertRaisesRegex(sqlite3.IntegrityError, "identity is immutable"),
        ):
            connection.execute(
                "UPDATE work_planning_selections SET source_revision = ? WHERE id = ?",
                ("f" * 40, selected["id"]),
            )

    def test_new_selection_supersedes_an_approval_for_the_same_work_thread(
        self,
    ) -> None:
        first = self.select()
        _, first_run, first_attempt = self.record_ready(first)
        first_plan = self.database.record_work_plan(
            first["id"],
            plan=plan(),
            author_run_id=first_run["id"],
            author_attempt_id=first_attempt["id"],
            expected_selection_version=2,
        )
        self.database.record_work_plan_disposition(
            first["id"],
            plan_id=first_plan["id"],
            plan_sha256=first_plan["content_sha256"],
            disposition=disposition(),
            expected_selection_version=3,
            recorded_by=self.operator["id"],
        )
        self.assertTrue(
            self.database.get_work_planning_selection(first["id"])["approval_effective"]
        )

        second = self.select(
            source_revision="b" * 40,
            idempotency_key="select-new-source-baseline",
        )
        superseded = self.database.get_work_planning_selection(first["id"])
        self.assertFalse(superseded["approval_effective"])
        self.assertIn("superseded_selection", superseded["stale_reasons"])

        _, second_run, second_attempt = self.record_ready(second)
        second_plan = self.database.record_work_plan(
            second["id"],
            plan=plan(revision=2),
            author_run_id=second_run["id"],
            author_attempt_id=second_attempt["id"],
            expected_selection_version=2,
        )
        self.database.record_work_plan_disposition(
            second["id"],
            plan_id=second_plan["id"],
            plan_sha256=second_plan["content_sha256"],
            disposition=disposition(),
            expected_selection_version=3,
            recorded_by=self.operator["id"],
        )

        approvals = self.database.list_work_planning_selections(
            "planning-project", state="approved"
        )
        self.assertEqual(
            [item["id"] for item in approvals if item["approval_effective"]],
            [second["id"]],
        )

    def test_selection_rejects_stale_or_incompatible_inputs(self) -> None:
        cases = (
            ({"work_item_id": "wki_" + "f" * 32}, "work item not found"),
            (
                {"expected_work_item_version_id": "wiv_" + "f" * 32},
                "work item version changed",
            ),
            ({"expected_thread_generation": 2}, "thread generation changed"),
            ({"expected_thread_version": 2}, "thread version changed"),
            ({"planner_profile_name": "Missing Planner"}, "planner profile"),
            ({"configuration_name": "missing"}, "configuration not found"),
            ({"expected_configuration_version": 2}, "configuration version"),
        )
        for index, (overrides, message) in enumerate(cases):
            with (
                self.subTest(message=message),
                self.assertRaisesRegex(
                    (ConflictError, ConcurrentUpdateError, NotFoundError), message
                ),
            ):
                self.select(
                    **overrides,
                    idempotency_key=f"incompatible-selection-{index}",
                )

        copy_identity = self.identity("copy_planner", "5")
        self.profile(
            "Copy Planner",
            copy_identity["id"],
            workspace_mode="copy_on_write",
        )
        with self.assertRaisesRegex(ConflictError, "read-only"):
            self.select(
                planner_profile_name="Copy Planner",
                idempotency_key="copy-planner-selection",
            )

        with self.database.connect() as connection:
            connection.execute(
                "UPDATE agent_profiles SET active = 0 WHERE name = 'Producer'"
            )
        with self.assertRaisesRegex(ConflictError, "inactive or incompatible"):
            self.select(idempotency_key="inactive-producer-selection")

    def test_selection_listing_is_bounded_by_project_and_state(self) -> None:
        selected = self.select()
        self.assertEqual(
            [
                item["id"]
                for item in self.database.list_work_planning_selections(
                    "planning-project"
                )
            ],
            [selected["id"]],
        )
        self.assertEqual(
            len(
                self.database.list_work_planning_selections(
                    "planning-project", state="selected"
                )
            ),
            1,
        )
        self.assertEqual(
            self.database.list_work_planning_selections(
                "planning-project", state="approved"
            ),
            [],
        )
        self.record_ready(selected)
        self.assertEqual(
            [
                item["id"]
                for item in self.database.list_work_planning_selections(
                    "planning-project"
                )
            ],
            [selected["id"]],
        )
        self.assertEqual(
            [
                item["id"]
                for item in self.database.list_work_planning_selections(
                    "planning-project", state="ready"
                )
            ],
            [selected["id"]],
        )
        self.assertEqual(
            self.database.list_work_planning_selections(
                "planning-project", state="selected"
            ),
            [],
        )
        descending_ids = [f"wps_{value:032x}" for value in range(101, 0, -1)]
        with (
            mock.patch.object(
                self.database, "now", return_value="2030-01-01T00:00:00.000000+00:00"
            ),
            mock.patch.object(self.database, "new_id", side_effect=descending_ids),
        ):
            second = self.select(
                source_revision="b" * 40,
                idempotency_key="second-list-selection",
            )
            self.assertEqual(
                [
                    item["id"]
                    for item in self.database.list_work_planning_selections(
                        "planning-project", limit=1
                    )
                ],
                [second["id"]],
            )
            self.assertEqual(
                [
                    item["id"]
                    for item in self.database.list_work_planning_selections(
                        "planning-project", state="selected", limit=1
                    )
                ],
                [second["id"]],
            )
            latest = second
            for index in range(100):
                latest = self.select(
                    source_revision=f"{index:040x}",
                    idempotency_key=f"bounded-list-selection-{index}",
                )
        bounded = self.database.list_work_planning_selections("planning-project")
        bounded_selected = self.database.list_work_planning_selections(
            "planning-project", state="selected"
        )
        self.assertEqual(len(bounded), 100)
        self.assertEqual(len(bounded_selected), 100)
        self.assertEqual(bounded[0]["id"], latest["id"])
        self.assertEqual(bounded_selected[0]["id"], latest["id"])
        self.assertNotIn(selected["id"], {item["id"] for item in bounded})
        self.assertNotIn(selected["id"], {item["id"] for item in bounded_selected})
        other_selected = self.select_for_other_project()
        self.assertEqual(
            [
                item["id"]
                for item in self.database.list_work_planning_selections(
                    "planning-project"
                )
            ],
            [item["id"] for item in bounded],
        )
        self.assertEqual(
            [
                item["id"]
                for item in self.database.list_work_planning_selections(
                    "planning-project", state="selected"
                )
            ],
            [item["id"] for item in bounded_selected],
        )
        self.assertNotIn(
            other_selected["id"],
            {
                item["id"]
                for item in self.database.list_work_planning_selections(
                    "planning-project"
                )
            },
        )
        self.assertNotIn(
            other_selected["id"],
            {
                item["id"]
                for item in self.database.list_work_planning_selections(
                    "planning-project", state="selected"
                )
            },
        )
        for invalid_limit in (0, 101, True):
            with (
                self.subTest(limit=invalid_limit),
                self.assertRaisesRegex(ValidationError, "limit"),
            ):
                self.database.list_work_planning_selections(
                    "planning-project",
                    limit=invalid_limit,  # type: ignore[arg-type]
                )
        with self.assertRaisesRegex(ValidationError, "state"):
            self.database.list_work_planning_selections(
                "planning-project", state="unknown"
            )
        with self.assertRaisesRegex(NotFoundError, "project not found"):
            self.database.list_work_planning_selections("missing-project")

    def test_incomplete_work_is_terminal_for_the_exact_selection(self) -> None:
        selected = self.select()
        run, attempt = self.planner_attempt()
        recorded = self.database.record_work_readiness(
            selected["id"],
            assessment=readiness("needs_refinement"),
            author_run_id=run["id"],
            author_attempt_id=attempt["id"],
            expected_selection_version=1,
        )

        self.assertEqual(recorded["verdict"], "needs_refinement")
        reconstructed = self.database.get_work_planning_selection(selected["id"])
        self.assertEqual(reconstructed["state"], "needs_refinement")
        self.assertEqual(reconstructed["version"], 2)
        with self.assertRaisesRegex(ConflictError, "work_ready"):
            self.database.record_work_plan(
                selected["id"],
                plan=plan(),
                author_run_id=run["id"],
                author_attempt_id=attempt["id"],
                expected_selection_version=2,
            )

    def test_changes_requested_round_then_exact_human_approval(self) -> None:
        selected = self.select()
        assessment, run, attempt = self.record_ready(selected)
        first = self.database.record_work_plan(
            selected["id"],
            plan=plan(),
            author_run_id=run["id"],
            author_attempt_id=attempt["id"],
            expected_selection_version=2,
        )
        changes = disposition("changes_requested")
        requested = self.database.record_work_plan_disposition(
            selected["id"],
            plan_id=first["id"],
            plan_sha256=first["content_sha256"],
            disposition=changes,
            expected_selection_version=3,
            recorded_by=self.operator["id"],
        )
        correction_run, correction_attempt = self.planner_attempt()
        revised = self.database.record_work_plan(
            selected["id"],
            plan=plan(revision=2),
            author_run_id=correction_run["id"],
            author_attempt_id=correction_attempt["id"],
            expected_selection_version=4,
        )
        with self.assertRaisesRegex(ConflictError, "exact current plan"):
            self.database.record_work_plan_disposition(
                selected["id"],
                plan_id=first["id"],
                plan_sha256=revised["content_sha256"],
                disposition=disposition(),
                expected_selection_version=5,
                recorded_by=self.operator["id"],
            )
        approved = self.database.record_work_plan_disposition(
            selected["id"],
            plan_id=revised["id"],
            plan_sha256=revised["content_sha256"],
            disposition=disposition(),
            expected_selection_version=5,
            recorded_by=self.operator["id"],
        )

        self.assertEqual(assessment["selection_version"], 1)
        self.assertEqual((first["sequence"], revised["sequence"]), (1, 2))
        self.assertIsNone(first["responds_to"])
        self.assertEqual(
            revised["responds_to"],
            {
                "plan_id": first["id"],
                "plan_sha256": first["content_sha256"],
                "disposition_id": requested["id"],
                "disposition_sha256": requested["content_sha256"],
            },
        )
        self.assertTrue(requested["id"].startswith("wpd_"))
        self.assertEqual(requested["decision"], "changes_requested")
        expected_requested_document = {
            "schema_version": 1,
            "selection": {
                "id": selected["id"],
                "version": 3,
                "work_item_version_id": selected["work_item_version_id"],
                "context_version_id": selected["context_version_id"],
                "source_revision": selected["source_revision"],
                "environment_sha256": selected["environment_sha256"],
            },
            "plan": {
                "id": first["id"],
                "sequence": first["sequence"],
                "content_sha256": first["content_sha256"],
            },
            "recorded_by": self.operator["id"],
            "disposition": changes.to_dict(),
        }
        self.assertEqual(
            requested["content_sha256"],
            content_sha256(canonical_json(expected_requested_document)),
        )
        self.assertEqual(approved["decision"], "approved")
        reconstructed = Database(self.database.path)
        reconstructed.initialize()
        record = reconstructed.get_work_planning_selection(selected["id"])
        self.assertEqual((record["state"], record["version"]), ("approved", 6))
        self.assertTrue(record["approval_effective"])
        self.assertEqual(record["current_plan"]["id"], revised["id"])
        self.assertEqual(len(record["plans"]), 2)
        self.assertEqual(
            [event["kind"] for event in record["events"]],
            [
                "work_planning.selected",
                "work_planning.readiness_recorded",
                "work_planning.plan_recorded",
                "work_planning.changes_requested",
                "work_planning.plan_recorded",
                "work_planning.approved",
            ],
        )
        self.assertEqual(
            {
                key: record["events"][3][key]
                for key in ("sequence", "kind", "from_state", "to_state", "metadata")
            },
            {
                "sequence": 4,
                "kind": "work_planning.changes_requested",
                "from_state": "planned",
                "to_state": "changes_requested",
                "metadata": {
                    "disposition_id": requested["id"],
                    "plan_id": first["id"],
                    "plan_sha256": first["content_sha256"],
                    "content_sha256": requested["content_sha256"],
                    "decision": "changes_requested",
                },
            },
        )
        self.assertEqual(
            {
                key: record["events"][5][key]
                for key in ("sequence", "kind", "from_state", "to_state", "metadata")
            },
            {
                "sequence": 6,
                "kind": "work_planning.approved",
                "from_state": "planned",
                "to_state": "approved",
                "metadata": {
                    "disposition_id": approved["id"],
                    "plan_id": revised["id"],
                    "plan_sha256": revised["content_sha256"],
                    "content_sha256": approved["content_sha256"],
                    "decision": "approved",
                },
            },
        )

    def test_authority_documents_and_read_projection_have_exact_shapes(self) -> None:
        selected = self.select()
        assessment, run, attempt = self.record_ready(selected)
        expected_assessment_document = {
            "schema_version": 1,
            "selection": {
                "id": selected["id"],
                "version": 1,
                "work_item_version_id": selected["work_item_version_id"],
                "context_version_id": selected["context_version_id"],
                "source_revision": selected["source_revision"],
                "environment_sha256": selected["environment_sha256"],
                "planner_profile_version_id": selected["planner_profile_version_id"],
            },
            "author": {"run_id": run["id"], "attempt_id": attempt["id"]},
            "assessment": assessment["assessment"],
        }
        self.assertEqual(
            assessment["content_sha256"],
            content_sha256(canonical_json(expected_assessment_document)),
        )
        readiness_keys = {
            "id",
            "selection_id",
            "selection_version",
            "content_sha256",
            "verdict",
            "assessment",
            "author_run_id",
            "author_attempt_id",
            "created_at",
        }
        self.assertEqual(set(assessment), readiness_keys)

        planned = self.database.record_work_plan(
            selected["id"],
            plan=plan(),
            author_run_id=run["id"],
            author_attempt_id=attempt["id"],
            expected_selection_version=2,
        )
        expected_plan_document = {
            "schema_version": 1,
            "selection": {
                "id": selected["id"],
                "version": 2,
                "work_item_version_id": selected["work_item_version_id"],
                "context_version_id": selected["context_version_id"],
                "source_revision": selected["source_revision"],
                "environment_sha256": selected["environment_sha256"],
                "planner_profile_version_id": selected["planner_profile_version_id"],
            },
            "sequence": 1,
            "responds_to": None,
            "readiness": {
                "id": assessment["id"],
                "content_sha256": assessment["content_sha256"],
            },
            "author": {"run_id": run["id"], "attempt_id": attempt["id"]},
            "plan": planned["plan"],
        }
        self.assertEqual(
            planned["content_sha256"],
            content_sha256(canonical_json(expected_plan_document)),
        )
        plan_keys = {
            "id",
            "selection_id",
            "sequence",
            "selection_version",
            "readiness_assessment_id",
            "content_sha256",
            "plan",
            "responds_to",
            "author_run_id",
            "author_attempt_id",
            "created_at",
        }
        self.assertEqual(set(planned), plan_keys)

        approved_disposition = disposition()
        approved = self.database.record_work_plan_disposition(
            selected["id"],
            plan_id=planned["id"],
            plan_sha256=planned["content_sha256"],
            disposition=approved_disposition,
            expected_selection_version=3,
            recorded_by=self.operator["id"],
        )
        disposition_keys = {
            "id",
            "selection_id",
            "plan_id",
            "selection_version",
            "content_sha256",
            "decision",
            "disposition",
            "recorded_by",
            "recorded_by_id",
            "created_at",
        }
        self.assertEqual(set(approved), disposition_keys)
        self.assertEqual(approved["disposition"], approved_disposition.to_dict())
        self.assertEqual(approved["recorded_by"], "operator")
        self.assertEqual(approved["recorded_by_id"], self.operator["id"])

        reconstructed = self.database.get_work_planning_selection(selected["id"])
        self.assertEqual(
            set(reconstructed),
            {
                "id",
                "project_key",
                "work_item_id",
                "work_item_version_id",
                "work_item_version",
                "work_thread_id",
                "thread_generation",
                "thread_version",
                "context_version_id",
                "context_version",
                "planner_profile_name",
                "planner_profile_version_id",
                "planner_profile_version",
                "configuration_name",
                "configuration_version_id",
                "configuration_version",
                "source_revision",
                "environment",
                "environment_sha256",
                "content_sha256",
                "request",
                "selected_by",
                "idempotency_key",
                "state",
                "version",
                "readiness",
                "plans",
                "current_plan",
                "current_disposition",
                "stale_reasons",
                "approval_effective",
                "events",
                "created_at",
                "updated_at",
            },
        )
        self.assertEqual(set(reconstructed["readiness"]), readiness_keys)
        self.assertEqual(set(reconstructed["plans"][0]), plan_keys | {"disposition"})
        self.assertEqual(reconstructed["plans"][0]["disposition"], approved)
        self.assertEqual(set(reconstructed["current_disposition"]), disposition_keys)
        self.assertEqual(reconstructed["current_disposition"], approved)
        event_keys = {
            "sequence",
            "kind",
            "from_state",
            "to_state",
            "metadata",
            "actor_user",
            "actor_run_id",
            "actor_attempt_id",
            "created_at",
        }
        self.assertTrue(reconstructed["events"])
        for event in reconstructed["events"]:
            self.assertEqual(set(event), event_keys)

    def test_stale_duplicate_wrong_plan_and_unauthorized_dispositions_fail(
        self,
    ) -> None:
        selected = self.select()
        _, run, attempt = self.record_ready(selected)
        planned = self.database.record_work_plan(
            selected["id"],
            plan=plan(),
            author_run_id=run["id"],
            author_attempt_id=attempt["id"],
            expected_selection_version=2,
        )
        with self.assertRaisesRegex(ConcurrentUpdateError, "version"):
            self.database.record_work_plan_disposition(
                selected["id"],
                plan_id=planned["id"],
                plan_sha256=planned["content_sha256"],
                disposition=disposition(),
                expected_selection_version=2,
                recorded_by=self.operator["id"],
            )
        with self.assertRaisesRegex(ConflictError, "exact current plan"):
            self.database.record_work_plan_disposition(
                selected["id"],
                plan_id=planned["id"],
                plan_sha256="f" * 64,
                disposition=disposition(),
                expected_selection_version=3,
                recorded_by=self.operator["id"],
            )
        with self.assertRaisesRegex(ConflictError, "disposition authority"):
            self.database.record_work_plan_disposition(
                selected["id"],
                plan_id=planned["id"],
                plan_sha256=planned["content_sha256"],
                disposition=disposition(),
                expected_selection_version=3,
                recorded_by=self.other["id"],
            )
        self.database.record_work_plan_disposition(
            selected["id"],
            plan_id=planned["id"],
            plan_sha256=planned["content_sha256"],
            disposition=disposition(),
            expected_selection_version=3,
            recorded_by=self.operator["id"],
        )
        with self.assertRaisesRegex(ConflictError, "awaiting disposition"):
            self.database.record_work_plan_disposition(
                selected["id"],
                plan_id=planned["id"],
                plan_sha256=planned["content_sha256"],
                disposition=disposition(),
                expected_selection_version=4,
                recorded_by=self.operator["id"],
            )

    def test_plan_disposition_and_event_records_are_append_only(self) -> None:
        selected = self.select()
        assessment, run, attempt = self.record_ready(selected)
        planned = self.database.record_work_plan(
            selected["id"],
            plan=plan(),
            author_run_id=run["id"],
            author_attempt_id=attempt["id"],
            expected_selection_version=2,
        )
        recorded = self.database.record_work_plan_disposition(
            selected["id"],
            plan_id=planned["id"],
            plan_sha256=planned["content_sha256"],
            disposition=disposition(),
            expected_selection_version=3,
            recorded_by=self.operator["id"],
        )

        with self.database.connect() as connection:
            for statement, target, message in (
                (
                    "UPDATE work_readiness_assessments "
                    "SET content_sha256 = content_sha256 WHERE id = ?",
                    assessment["id"],
                    "work-readiness assessments are immutable",
                ),
                (
                    "UPDATE work_plans SET content_sha256 = content_sha256 "
                    "WHERE id = ?",
                    planned["id"],
                    "work plans are immutable",
                ),
                (
                    "UPDATE work_plan_dispositions "
                    "SET content_sha256 = content_sha256 WHERE id = ?",
                    recorded["id"],
                    "work-plan dispositions are immutable",
                ),
                (
                    "UPDATE work_planning_events SET kind = kind "
                    "WHERE selection_id = ?",
                    selected["id"],
                    "work-planning events are immutable",
                ),
            ):
                with (
                    self.subTest(message=message),
                    self.assertRaisesRegex(sqlite3.IntegrityError, message),
                ):
                    connection.execute(statement, (target,))

            for statement, target, message in (
                (
                    "DELETE FROM work_readiness_assessments WHERE id = ?",
                    assessment["id"],
                    "work-readiness assessments cannot be deleted",
                ),
                (
                    "DELETE FROM work_plans WHERE id = ?",
                    planned["id"],
                    "work plans cannot be deleted",
                ),
                (
                    "DELETE FROM work_plan_dispositions WHERE id = ?",
                    recorded["id"],
                    "work-plan dispositions cannot be deleted",
                ),
                (
                    "DELETE FROM work_planning_events WHERE selection_id = ?",
                    selected["id"],
                    "work-planning events cannot be deleted",
                ),
            ):
                with (
                    self.subTest(message=message),
                    self.assertRaisesRegex(sqlite3.IntegrityError, message),
                ):
                    connection.execute(statement, (target,))

    def test_planning_writers_roll_back_injected_mid_write_failures(self) -> None:
        def failing_connection(fragment: str) -> object:
            return fail_after_statement(self.database, fragment)

        with (
            mock.patch.object(
                self.database,
                "_connection",
                new=lambda connection=None: failing_connection(
                    "INSERT INTO work_planning_authority_versions"
                ),
            ),
            self.assertRaisesRegex(RuntimeError, "injected failure"),
        ):
            self.database.set_work_planning_authority(
                project_key="planning-project",
                user_handle="operator",
                can_select=False,
                can_disposition=True,
                expected_version=1,
                changed_by=self.operator["id"],
            )
        self.assertEqual(
            self.database.get_work_planning_authority("planning-project", "operator")[
                "version"
            ],
            1,
        )

        with (
            mock.patch.object(
                self.database,
                "_connection",
                new=lambda connection=None: failing_connection(
                    "INSERT INTO work_planning_selections"
                ),
            ),
            self.assertRaisesRegex(RuntimeError, "injected failure"),
        ):
            self.select()
        self.assertEqual(
            self.database.list_work_planning_selections("planning-project"), []
        )

        selected = self.select()
        run, attempt = self.planner_attempt()
        with (
            mock.patch.object(
                self.database,
                "_connection",
                new=lambda connection=None: failing_connection(
                    "INSERT INTO work_readiness_assessments"
                ),
            ),
            self.assertRaisesRegex(RuntimeError, "injected failure"),
        ):
            self.database.record_work_readiness(
                selected["id"],
                assessment=readiness(),
                author_run_id=run["id"],
                author_attempt_id=attempt["id"],
                expected_selection_version=1,
            )
        after_readiness_failure = self.database.get_work_planning_selection(
            selected["id"]
        )
        self.assertEqual(after_readiness_failure["state"], "selected")
        self.assertIsNone(after_readiness_failure["readiness"])

        self.database.record_work_readiness(
            selected["id"],
            assessment=readiness(),
            author_run_id=run["id"],
            author_attempt_id=attempt["id"],
            expected_selection_version=1,
        )
        with (
            mock.patch.object(
                self.database,
                "_connection",
                new=lambda connection=None: failing_connection(
                    "INSERT INTO work_plans"
                ),
            ),
            self.assertRaisesRegex(RuntimeError, "injected failure"),
        ):
            self.database.record_work_plan(
                selected["id"],
                plan=plan(),
                author_run_id=run["id"],
                author_attempt_id=attempt["id"],
                expected_selection_version=2,
            )
        after_plan_failure = self.database.get_work_planning_selection(selected["id"])
        self.assertEqual(after_plan_failure["state"], "ready")
        self.assertEqual(after_plan_failure["plans"], [])

        planned = self.database.record_work_plan(
            selected["id"],
            plan=plan(),
            author_run_id=run["id"],
            author_attempt_id=attempt["id"],
            expected_selection_version=2,
        )
        with (
            mock.patch.object(
                self.database,
                "_connection",
                new=lambda connection=None: failing_connection(
                    "UPDATE work_planning_selections SET state = ?"
                ),
            ),
            self.assertRaisesRegex(RuntimeError, "injected failure"),
        ):
            self.database.record_work_plan_disposition(
                selected["id"],
                plan_id=planned["id"],
                plan_sha256=planned["content_sha256"],
                disposition=disposition(),
                expected_selection_version=3,
                recorded_by=self.operator["id"],
            )
        after_disposition_failure = self.database.get_work_planning_selection(
            selected["id"]
        )
        self.assertEqual(after_disposition_failure["state"], "planned")
        self.assertIsNone(after_disposition_failure["current_disposition"])

    def test_plan_correction_history_stops_at_the_configured_ceiling(self) -> None:
        revised_configuration = self.database.revise_workflow_configuration(
            project_key="planning-project",
            name="default",
            spec=WorkflowConfigurationSpec.from_mapping(
                {
                    "schema_version": 1,
                    "review_separation": "different_profile_and_identity",
                    "maintainer_approval": True,
                    "validations": [],
                    "max_correction_rounds": 1,
                    "landing_mode": "manual",
                }
            ),
            producer_profile_name="Producer",
            reviewer_profile_name="Reviewer",
            created_by=self.operator["id"],
        )
        selected = self.select(
            expected_configuration_version=revised_configuration["version"],
            idempotency_key="bounded-plan-corrections",
        )
        _, run, attempt = self.record_ready(selected)
        first = self.database.record_work_plan(
            selected["id"],
            plan=plan(),
            author_run_id=run["id"],
            author_attempt_id=attempt["id"],
            expected_selection_version=2,
        )
        self.database.record_work_plan_disposition(
            selected["id"],
            plan_id=first["id"],
            plan_sha256=first["content_sha256"],
            disposition=disposition("changes_requested"),
            expected_selection_version=3,
            recorded_by=self.operator["id"],
        )
        second = self.database.record_work_plan(
            selected["id"],
            plan=plan(revision=2),
            author_run_id=run["id"],
            author_attempt_id=attempt["id"],
            expected_selection_version=4,
        )
        self.database.record_work_plan_disposition(
            selected["id"],
            plan_id=second["id"],
            plan_sha256=second["content_sha256"],
            disposition=disposition("changes_requested"),
            expected_selection_version=5,
            recorded_by=self.operator["id"],
        )

        with self.assertRaisesRegex(ConflictError, "correction limit"):
            self.database.record_work_plan(
                selected["id"],
                plan=plan(revision=3),
                author_run_id=run["id"],
                author_attempt_id=attempt["id"],
                expected_selection_version=6,
            )

    def test_planner_identity_cannot_approve_its_own_plan(self) -> None:
        planner_user = self.database.create_user("planner-user", "Planner User")
        self.database.store_krab_identity(
            self.instance["id"],
            KrabIdentity("usr_" + "1" * 32, "planner_bot", 1),
            "file:/private/planner_bot",
            user_id=planner_user["id"],
        )
        self.database.set_work_planning_authority(
            project_key="planning-project",
            user_handle="planner-user",
            can_select=False,
            can_disposition=True,
            expected_version=0,
            changed_by=self.operator["id"],
        )
        selected = self.select()
        _, run, attempt = self.record_ready(selected)
        planned = self.database.record_work_plan(
            selected["id"],
            plan=plan(),
            author_run_id=run["id"],
            author_attempt_id=attempt["id"],
            expected_selection_version=2,
        )

        with self.assertRaisesRegex(ConflictError, "own plan"):
            self.database.record_work_plan_disposition(
                selected["id"],
                plan_id=planned["id"],
                plan_sha256=planned["content_sha256"],
                disposition=disposition(),
                expected_selection_version=3,
                recorded_by=planner_user["id"],
            )

    def test_material_pin_changes_prevent_approval_and_mark_prior_approval_stale(
        self,
    ) -> None:
        selected = self.select()
        _, run, attempt = self.record_ready(selected)
        planned = self.database.record_work_plan(
            selected["id"],
            plan=plan(),
            author_run_id=run["id"],
            author_attempt_id=attempt["id"],
            expected_selection_version=2,
        )
        second_context = self.database.add_project_context(
            "planning-project",
            ProjectContext.from_mapping(
                {
                    "purpose": "Maintain the smallest honest coordination service.",
                    "instructions": ["Use RED-first tests.", "Publish schemas."],
                }
            ),
            self.operator["id"],
        )
        with self.assertRaisesRegex(ConflictError, "project context changed"):
            self.database.record_work_plan_disposition(
                selected["id"],
                plan_id=planned["id"],
                plan_sha256=planned["content_sha256"],
                disposition=disposition(),
                expected_selection_version=3,
                recorded_by=self.operator["id"],
            )

        current = self.select(
            expected_context_version_id=second_context["context_version_id"],
            idempotency_key="select-plan-current-context",
        )
        _, current_run, current_attempt = self.record_ready(current)
        current_plan = self.database.record_work_plan(
            current["id"],
            plan=plan(),
            author_run_id=current_run["id"],
            author_attempt_id=current_attempt["id"],
            expected_selection_version=2,
        )
        self.database.record_work_plan_disposition(
            current["id"],
            plan_id=current_plan["id"],
            plan_sha256=current_plan["content_sha256"],
            disposition=disposition(),
            expected_selection_version=3,
            recorded_by=self.operator["id"],
        )
        self.database.add_project_context(
            "planning-project",
            ProjectContext.from_mapping(
                {
                    "purpose": "Maintain the smallest honest coordination service.",
                    "instructions": [
                        "Use RED-first tests.",
                        "Publish schemas.",
                        "Keep liveness distinct from readiness.",
                    ],
                }
            ),
            self.operator["id"],
        )
        self.database.import_work_item(
            project_key="planning-project",
            envelope=self.envelope(updated=True),
            imported_by=self.operator["id"],
        )
        self.database.add_agent_profile_version(
            name="Planner",
            spec=AgentProfileSpec.create(
                image="planner@sha256:def",
                command=["planner", "run"],
                workspace_mode="read_only",
                network_mode="none",
            ),
            krab_identity_id=self.planner_identity["id"],
            created_by=self.operator["id"],
        )
        self.database.revise_workflow_configuration(
            project_key="planning-project",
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
            created_by=self.operator["id"],
        )
        reconstructed = self.database.get_work_planning_selection(current["id"])
        self.assertFalse(reconstructed["approval_effective"])
        self.assertEqual(
            set(reconstructed["stale_reasons"]),
            {
                "project_context",
                "work_item",
                "planner_profile",
                "implementation_configuration",
            },
        )

    def test_material_pin_guards_apply_before_readiness_and_plan_writes(self) -> None:
        stale_before_readiness = self.select()
        first_run, first_attempt = self.planner_attempt()
        second_context = self.database.add_project_context(
            "planning-project",
            ProjectContext.from_mapping(
                {
                    "purpose": "Maintain the smallest honest coordination service.",
                    "instructions": ["Use RED-first tests.", "Publish schemas."],
                }
            ),
            self.operator["id"],
        )
        with self.assertRaisesRegex(ConflictError, "project context changed"):
            self.database.record_work_readiness(
                stale_before_readiness["id"],
                assessment=readiness(),
                author_run_id=first_run["id"],
                author_attempt_id=first_attempt["id"],
                expected_selection_version=1,
            )

        stale_before_plan = self.select(
            expected_context_version_id=second_context["context_version_id"],
            idempotency_key="selection-before-stale-plan",
        )
        _, plan_run, plan_attempt = self.record_ready(stale_before_plan)
        self.database.add_project_context(
            "planning-project",
            ProjectContext.from_mapping(
                {
                    "purpose": "Maintain the smallest honest coordination service.",
                    "instructions": [
                        "Use RED-first tests.",
                        "Publish schemas.",
                        "Keep liveness distinct from readiness.",
                    ],
                }
            ),
            self.operator["id"],
        )
        with self.assertRaisesRegex(ConflictError, "project context changed"):
            self.database.record_work_plan(
                stale_before_plan["id"],
                plan=plan(),
                author_run_id=plan_run["id"],
                author_attempt_id=plan_attempt["id"],
                expected_selection_version=2,
            )

    def test_completed_work_thread_makes_the_selection_stale(self) -> None:
        selected = self.select()
        with self.database.connect() as connection:
            connection.execute(
                "UPDATE work_threads SET state = 'completed', completed_at = ? "
                "WHERE id = ?",
                (self.database.now(), selected["work_thread_id"]),
            )

        reconstructed = self.database.get_work_planning_selection(selected["id"])

        self.assertEqual(reconstructed["stale_reasons"], ["work_thread"])
        self.assertFalse(reconstructed["approval_effective"])

    def test_author_records_require_exact_live_planner_provenance(self) -> None:
        selected = self.select()
        producer_run = self.database.create_run(
            project_key="planning-project",
            profile_name="Producer",
            work_item_id=self.work_item["id"],
            requested_by=self.operator["id"],
            source_revision=self.SOURCE_REVISION,
        )
        producer_attempt = self.database.begin_run_attempt(
            producer_run["id"],
            runtime_adapter="command",
            owner_id="wrong-role",
            expected_run_version=1,
        )
        producer_attempt = self.database.start_run_attempt(
            producer_attempt["id"],
            owner_id="wrong-role",
            expected_attempt_version=1,
            expected_run_version=2,
            source_revision=self.SOURCE_REVISION,
            container_id="producer-container",
            container_name="producer",
            image_id="producer@sha256:abc",
        )
        with self.assertRaisesRegex(ConflictError, "planner profile"):
            self.database.record_work_readiness(
                selected["id"],
                assessment=readiness(),
                author_run_id=producer_run["id"],
                author_attempt_id=producer_attempt["id"],
                expected_selection_version=1,
            )

    def test_author_run_and_attempt_must_be_the_same_live_worker(self) -> None:
        selected = self.select()
        first_run, first_attempt = self.planner_attempt()
        second_run, second_attempt = self.planner_attempt()

        with self.assertRaisesRegex(ConflictError, "run and attempt"):
            self.database.record_work_readiness(
                selected["id"],
                assessment=readiness(),
                author_run_id=first_run["id"],
                author_attempt_id=second_attempt["id"],
                expected_selection_version=1,
            )
        self.database.record_work_readiness(
            selected["id"],
            assessment=readiness(),
            author_run_id=first_run["id"],
            author_attempt_id=first_attempt["id"],
            expected_selection_version=1,
        )
        with self.assertRaisesRegex(ConflictError, "awaiting readiness"):
            self.database.record_work_readiness(
                selected["id"],
                assessment=readiness(),
                author_run_id=second_run["id"],
                author_attempt_id=second_attempt["id"],
                expected_selection_version=2,
            )

    def test_author_attempt_must_be_running_at_the_selected_source(self) -> None:
        selected = self.select()
        run, attempt = self.planner_attempt()
        with self.database.connect() as connection:
            connection.execute(
                "UPDATE run_attempts SET source_revision = ? WHERE id = ?",
                ("b" * 40, attempt["id"]),
            )
        with self.assertRaisesRegex(ConflictError, "attempt source revision"):
            self.database.record_work_readiness(
                selected["id"],
                assessment=readiness(),
                author_run_id=run["id"],
                author_attempt_id=attempt["id"],
                expected_selection_version=1,
            )

        with self.database.connect() as connection:
            connection.execute(
                "UPDATE run_attempts SET source_revision = ?, state = 'preparing' "
                "WHERE id = ?",
                (self.SOURCE_REVISION, attempt["id"]),
            )
        with self.assertRaisesRegex(ConflictError, "attempt is not running"):
            self.database.record_work_readiness(
                selected["id"],
                assessment=readiness(),
                author_run_id=run["id"],
                author_attempt_id=attempt["id"],
                expected_selection_version=1,
            )


if __name__ == "__main__":
    unittest.main()
