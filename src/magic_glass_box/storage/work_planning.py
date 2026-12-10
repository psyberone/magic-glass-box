from __future__ import annotations

import json
import re
import sqlite3
from collections.abc import Mapping
from typing import Any

from ..domain import (
    AgentProfileSpec,
    ValidationError,
    WorkspaceMode,
    canonical_json,
    content_sha256,
    require_string,
    validate_handle,
    validate_name,
    validate_project_key,
)
from ..krab import IDEMPOTENCY_KEY_RE
from ..work_planning import (
    WorkPlan,
    WorkPlanDecision,
    WorkPlanDisposition,
    WorkReadinessAssessment,
    WorkReadinessVerdict,
)
from ..workflows import (
    IMPLEMENTATION_TEMPLATE_ID,
    IMPLEMENTATION_TEMPLATE_REVISION,
    WorkflowConfigurationSpec,
)
from .errors import (
    ConcurrentUpdateError,
    ConflictError,
    NotFoundError,
    StorageError,
)

OBJECT_REVISION_RE = re.compile(r"^(?:[0-9a-f]{40}|[0-9a-f]{64})$")
MAX_WORK_PLANNING_SELECTIONS = 100


class WorkPlanningStorage:
    """Durable M20A admission, planning, and human-disposition authority."""

    @staticmethod
    def _planning_positive_integer(value: object, *, field: str) -> int:
        if isinstance(value, bool) or not isinstance(value, int) or value < 1:
            raise ValidationError(f"{field} must be a positive integer")
        return value

    @staticmethod
    def _planning_nonnegative_integer(value: object, *, field: str) -> int:
        if isinstance(value, bool) or not isinstance(value, int) or value < 0:
            raise ValidationError(f"{field} must be a non-negative integer")
        return value

    @staticmethod
    def _planning_source_revision(value: object) -> str:
        if not isinstance(value, str) or OBJECT_REVISION_RE.fullmatch(value) is None:
            raise ValidationError(
                "source_revision must be a lowercase 40- or 64-character object ID"
            )
        return value

    @staticmethod
    def _planning_idempotency_key(value: object) -> str:
        if not isinstance(value, str) or IDEMPOTENCY_KEY_RE.fullmatch(value) is None:
            raise ValidationError("idempotency_key is invalid")
        return value

    @staticmethod
    def _planning_authority_row(
        connection: sqlite3.Connection,
        *,
        project_id: str,
        user_id: str,
    ) -> sqlite3.Row | None:
        return connection.execute(
            "SELECT id, version, can_select, can_disposition, changed_by, "
            "created_at FROM work_planning_authority_versions "
            "WHERE project_id = ? AND user_id = ? "
            "ORDER BY version DESC LIMIT 1",
            (project_id, user_id),
        ).fetchone()

    @classmethod
    def _require_planning_authority(
        cls,
        connection: sqlite3.Connection,
        *,
        project_id: str,
        user_id: str,
        capability: str,
    ) -> sqlite3.Row:
        authority = cls._planning_authority_row(
            connection, project_id=project_id, user_id=user_id
        )
        column = {
            "selection": "can_select",
            "disposition": "can_disposition",
        }[capability]
        if authority is None or authority[column] != 1:
            raise ConflictError(f"user lacks project-local plan {capability} authority")
        return authority

    def set_work_planning_authority(
        self,
        *,
        project_key: str,
        user_handle: str,
        can_select: bool,
        can_disposition: bool,
        expected_version: int,
        changed_by: str,
    ) -> dict[str, Any]:
        project_key = validate_project_key(project_key)
        user_handle = validate_handle(user_handle)
        if not isinstance(can_select, bool) or not isinstance(can_disposition, bool):
            raise ValidationError("work-planning authority flags must be boolean")
        self._planning_nonnegative_integer(expected_version, field="expected_version")
        changed_by = require_string(changed_by, field="changed_by", max_bytes=64)
        authority_id = self.new_id("wpa")
        now = self.now()
        with self._connection() as connection:
            try:
                connection.execute("BEGIN IMMEDIATE")
                self._active_user(
                    connection, changed_by, role="work-planning authority operator"
                )
                project = connection.execute(
                    "SELECT id, active FROM projects WHERE krab_project_key = ?",
                    (project_key,),
                ).fetchone()
                if project is None or project["active"] != 1:
                    raise NotFoundError(f"active project not found: {project_key}")
                user = connection.execute(
                    "SELECT id, active FROM users WHERE handle = ?", (user_handle,)
                ).fetchone()
                if user is None or user["active"] != 1:
                    raise NotFoundError(f"active local user not found: {user_handle}")
                current = self._planning_authority_row(
                    connection, project_id=project["id"], user_id=user["id"]
                )
                current_version = 0 if current is None else current["version"]
                if current_version != expected_version:
                    raise ConcurrentUpdateError(
                        f"work-planning authority version is {current_version}, "
                        f"expected {expected_version}"
                    )
                if current is not None and (
                    bool(current["can_select"]) == can_select
                    and bool(current["can_disposition"]) == can_disposition
                ):
                    connection.commit()
                    return self.get_work_planning_authority(project_key, user_handle)
                connection.execute(
                    "INSERT INTO work_planning_authority_versions "
                    "(id, project_id, user_id, version, can_select, "
                    "can_disposition, changed_by, created_at) "
                    "VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
                    (
                        authority_id,
                        project["id"],
                        user["id"],
                        current_version + 1,
                        int(can_select),
                        int(can_disposition),
                        changed_by,
                        now,
                    ),
                )
                connection.commit()
            except (
                ConcurrentUpdateError,
                ConflictError,
                NotFoundError,
                ValidationError,
            ):
                connection.rollback()
                raise
            except sqlite3.IntegrityError as exc:
                connection.rollback()
                raise ConflictError(
                    "work-planning authority could not be recorded"
                ) from exc
        return self.get_work_planning_authority(project_key, user_handle)

    def get_work_planning_authority(
        self, project_key: str, user_handle: str
    ) -> dict[str, Any]:
        project_key = validate_project_key(project_key)
        user_handle = validate_handle(user_handle)
        with self._read_snapshot() as connection:
            row = connection.execute(
                "SELECT authority.id, authority.version, authority.can_select, "
                "authority.can_disposition, authority.created_at, "
                "project.krab_project_key AS project_key, user.handle AS user, "
                "operator.handle AS changed_by "
                "FROM projects project JOIN users user ON user.handle = ? "
                "JOIN work_planning_authority_versions authority "
                "ON authority.project_id = project.id "
                "AND authority.user_id = user.id "
                "JOIN users operator ON operator.id = authority.changed_by "
                "WHERE project.krab_project_key = ? "
                "ORDER BY authority.version DESC LIMIT 1",
                (user_handle, project_key),
            ).fetchone()
        if row is None:
            raise NotFoundError(
                f"work-planning authority not found: {project_key}/{user_handle}"
            )
        result = dict(row)
        result["can_select"] = bool(result["can_select"])
        result["can_disposition"] = bool(result["can_disposition"])
        return result

    @staticmethod
    def _selection_request(
        *,
        project_key: str,
        work_item_id: str,
        planner_profile_name: str,
        configuration_name: str,
        source_revision: str,
        expected_context_version_id: str,
        expected_work_item_version_id: str,
        expected_thread_generation: int,
        expected_thread_version: int,
        expected_configuration_version: int,
    ) -> dict[str, Any]:
        return {
            "schema_version": 1,
            "project_key": project_key,
            "work_item_id": work_item_id,
            "planner_profile_name": planner_profile_name,
            "configuration_name": configuration_name,
            "source_revision": source_revision,
            "expected_context_version_id": expected_context_version_id,
            "expected_work_item_version_id": expected_work_item_version_id,
            "expected_thread_generation": expected_thread_generation,
            "expected_thread_version": expected_thread_version,
            "expected_configuration_version": expected_configuration_version,
        }

    @staticmethod
    def _selection_content(
        *,
        project_id: str,
        work_item_id: str,
        work_item_version_id: str,
        work_thread_id: str,
        thread_generation: int,
        thread_version: int,
        context_version_id: str,
        planner_profile_version_id: str,
        configuration_version_id: str,
        source_revision: str,
        environment_sha256: str,
        request: Mapping[str, Any],
    ) -> dict[str, Any]:
        return {
            "schema_version": 1,
            "project_id": project_id,
            "work_item_id": work_item_id,
            "work_item_version_id": work_item_version_id,
            "work_thread_id": work_thread_id,
            "thread_generation": thread_generation,
            "thread_version": thread_version,
            "context_version_id": context_version_id,
            "planner_profile_version_id": planner_profile_version_id,
            "configuration_version_id": configuration_version_id,
            "source_revision": source_revision,
            "environment_sha256": environment_sha256,
            "request": dict(request),
        }

    def select_work_item_for_planning(
        self,
        *,
        project_key: str,
        work_item_id: str,
        planner_profile_name: str,
        configuration_name: str,
        source_revision: str,
        expected_context_version_id: str,
        expected_work_item_version_id: str,
        expected_thread_generation: int,
        expected_thread_version: int,
        expected_configuration_version: int,
        selected_by: str,
        idempotency_key: str,
    ) -> dict[str, Any]:
        project_key = validate_project_key(project_key)
        work_item_id = require_string(work_item_id, field="work_item_id", max_bytes=64)
        planner_profile_name = validate_name(
            planner_profile_name, field="planner profile name"
        )
        configuration_name = validate_name(
            configuration_name, field="workflow configuration name"
        )
        source_revision = self._planning_source_revision(source_revision)
        expected_context_version_id = require_string(
            expected_context_version_id,
            field="expected_context_version_id",
            max_bytes=64,
        )
        expected_work_item_version_id = require_string(
            expected_work_item_version_id,
            field="expected_work_item_version_id",
            max_bytes=64,
        )
        for value, field in (
            (expected_thread_generation, "expected_thread_generation"),
            (expected_thread_version, "expected_thread_version"),
            (expected_configuration_version, "expected_configuration_version"),
        ):
            self._planning_positive_integer(value, field=field)
        selected_by = require_string(selected_by, field="selected_by", max_bytes=64)
        idempotency_key = self._planning_idempotency_key(idempotency_key)
        request = self._selection_request(
            project_key=project_key,
            work_item_id=work_item_id,
            planner_profile_name=planner_profile_name,
            configuration_name=configuration_name,
            source_revision=source_revision,
            expected_context_version_id=expected_context_version_id,
            expected_work_item_version_id=expected_work_item_version_id,
            expected_thread_generation=expected_thread_generation,
            expected_thread_version=expected_thread_version,
            expected_configuration_version=expected_configuration_version,
        )
        request_json = canonical_json(request)
        selection_id = self.new_id("wps")
        now = self.now()
        with self._connection() as connection:
            try:
                connection.execute("BEGIN IMMEDIATE")
                self._active_user(connection, selected_by, role="work selector")
                project = connection.execute(
                    "SELECT project.id, project.active, project.krab_instance_id, "
                    "context.id AS context_version_id "
                    "FROM projects project JOIN project_context_versions context "
                    "ON context.project_id = project.id "
                    "WHERE project.krab_project_key = ? "
                    "ORDER BY context.version DESC LIMIT 1",
                    (project_key,),
                ).fetchone()
                if project is None or project["active"] != 1:
                    raise NotFoundError(f"active project not found: {project_key}")
                self._require_planning_authority(
                    connection,
                    project_id=project["id"],
                    user_id=selected_by,
                    capability="selection",
                )
                existing = connection.execute(
                    "SELECT id, request_json FROM work_planning_selections "
                    "WHERE selected_by = ? AND idempotency_key = ?",
                    (selected_by, idempotency_key),
                ).fetchone()
                if existing is not None:
                    if existing["request_json"] != request_json:
                        raise ConflictError(
                            "idempotency key already names another planning selection"
                        )
                    stored_id = existing["id"]
                    connection.commit()
                else:
                    if project["context_version_id"] != expected_context_version_id:
                        raise ConcurrentUpdateError("project context version changed")
                    item = connection.execute(
                        "SELECT version.id AS work_item_version_id, "
                        "thread.id AS work_thread_id, thread.generation, "
                        "thread.version AS thread_version, thread.state "
                        "FROM work_items item JOIN work_item_versions version "
                        "ON version.work_item_id = item.id "
                        "JOIN work_threads thread ON thread.work_item_id = item.id "
                        "WHERE item.id = ? AND item.project_id = ? "
                        "ORDER BY version.version DESC, thread.generation DESC LIMIT 1",
                        (work_item_id, project["id"]),
                    ).fetchone()
                    if item is None:
                        raise NotFoundError(
                            f"work item not found for project: {work_item_id}"
                        )
                    if item["state"] != "active":
                        raise ConflictError("work item is not active")
                    if item["work_item_version_id"] != expected_work_item_version_id:
                        raise ConcurrentUpdateError("work item version changed")
                    if item["generation"] != expected_thread_generation:
                        raise ConcurrentUpdateError("work thread generation changed")
                    if item["thread_version"] != expected_thread_version:
                        raise ConcurrentUpdateError("work thread version changed")
                    planner = connection.execute(
                        "SELECT profile.id AS profile_id, profile.active, "
                        "version.id AS profile_version_id, version.spec_json, "
                        "version.content_sha256, identity.krab_instance_id "
                        "FROM agent_profiles profile "
                        "JOIN agent_profile_versions version "
                        "ON version.profile_id = profile.id "
                        "JOIN krab_identities identity "
                        "ON identity.id = version.krab_identity_id "
                        "WHERE profile.name = ? "
                        "ORDER BY version.version DESC LIMIT 1",
                        (planner_profile_name,),
                    ).fetchone()
                    if planner is None or planner["active"] != 1:
                        raise NotFoundError(
                            f"active planner profile not found: {planner_profile_name}"
                        )
                    if planner["krab_instance_id"] != project["krab_instance_id"]:
                        raise ConflictError(
                            "planner profile and project use different Krab instances"
                        )
                    planner_spec = self._planning_profile_spec(planner, role="planner")
                    if planner_spec.workspace_mode is not WorkspaceMode.READ_ONLY:
                        raise ConflictError(
                            "work-planning profile must use a read-only workspace"
                        )
                    configuration = connection.execute(
                        "SELECT configuration.id AS configuration_id, "
                        "version.id AS configuration_version_id, version.version, "
                        "version.template_definition_id, version.content_sha256 "
                        "FROM workflow_configurations configuration "
                        "JOIN workflow_configuration_versions version "
                        "ON version.configuration_id = configuration.id "
                        "WHERE configuration.project_id = ? "
                        "AND configuration.name = ? "
                        "ORDER BY version.version DESC LIMIT 1",
                        (project["id"], configuration_name),
                    ).fetchone()
                    if configuration is None:
                        raise NotFoundError(
                            "workflow configuration not found: "
                            f"{project_key}/{configuration_name}"
                        )
                    if configuration["version"] != expected_configuration_version:
                        raise ConcurrentUpdateError(
                            "workflow configuration version changed"
                        )
                    if (
                        configuration["template_definition_id"]
                        != IMPLEMENTATION_TEMPLATE_ID
                    ):
                        raise ConflictError(
                            "work planning requires the implementation prescription"
                        )
                    roles = connection.execute(
                        "SELECT binding.role, version.id AS profile_version_id, "
                        "version.spec_json, version.content_sha256, "
                        "profile.active, identity.krab_instance_id "
                        "FROM workflow_configuration_role_bindings binding "
                        "JOIN agent_profile_versions version "
                        "ON version.id = binding.profile_version_id "
                        "JOIN agent_profiles profile "
                        "ON profile.id = version.profile_id "
                        "JOIN krab_identities identity "
                        "ON identity.id = version.krab_identity_id "
                        "WHERE binding.configuration_version_id = ?",
                        (configuration["configuration_version_id"],),
                    ).fetchall()
                    by_role = {role["role"]: role for role in roles}
                    if set(by_role) != {"producer", "reviewer"}:
                        raise StorageError(
                            "stored implementation configuration roles do not match"
                        )
                    if any(
                        role["active"] != 1
                        or role["krab_instance_id"] != project["krab_instance_id"]
                        for role in roles
                    ):
                        raise ConflictError(
                            "implementation role profile is inactive or incompatible"
                        )
                    producer_spec = self._planning_profile_spec(
                        by_role["producer"], role="producer"
                    )
                    if producer_spec.workspace_mode is not WorkspaceMode.COPY_ON_WRITE:
                        raise StorageError(
                            "stored producer profile is not copy-on-write"
                        )
                    environment = {
                        "schema_version": 1,
                        "configuration_version_id": configuration[
                            "configuration_version_id"
                        ],
                        "configuration_version": configuration["version"],
                        "configuration_sha256": configuration["content_sha256"],
                        "template_definition_id": IMPLEMENTATION_TEMPLATE_ID,
                        "template_revision": IMPLEMENTATION_TEMPLATE_REVISION,
                        "producer_profile_version_id": by_role["producer"][
                            "profile_version_id"
                        ],
                        "producer_profile_sha256": by_role["producer"][
                            "content_sha256"
                        ],
                        "producer_profile": producer_spec.to_dict(),
                    }
                    environment_json = canonical_json(environment)
                    environment_sha256 = content_sha256(environment_json)
                    content = self._selection_content(
                        project_id=project["id"],
                        work_item_id=work_item_id,
                        work_item_version_id=item["work_item_version_id"],
                        work_thread_id=item["work_thread_id"],
                        thread_generation=item["generation"],
                        thread_version=item["thread_version"],
                        context_version_id=project["context_version_id"],
                        planner_profile_version_id=planner["profile_version_id"],
                        configuration_version_id=configuration[
                            "configuration_version_id"
                        ],
                        source_revision=source_revision,
                        environment_sha256=environment_sha256,
                        request=request,
                    )
                    selection_sha256 = content_sha256(canonical_json(content))
                    existing_exact = connection.execute(
                        "SELECT id FROM work_planning_selections WHERE "
                        "work_item_version_id = ? AND context_version_id = ? "
                        "AND source_revision = ? AND planner_profile_version_id = ? "
                        "AND configuration_version_id = ? AND thread_generation = ?",
                        (
                            item["work_item_version_id"],
                            project["context_version_id"],
                            source_revision,
                            planner["profile_version_id"],
                            configuration["configuration_version_id"],
                            item["generation"],
                        ),
                    ).fetchone()
                    if existing_exact is not None:
                        raise ConflictError(
                            "work-planning selection already exists: "
                            f"{existing_exact['id']}"
                        )
                    connection.execute(
                        "INSERT INTO work_planning_selections "
                        "(id, project_id, work_item_id, work_item_version_id, "
                        "work_thread_id, thread_generation, thread_version, "
                        "context_version_id, planner_profile_version_id, "
                        "configuration_version_id, source_revision, "
                        "environment_json, environment_sha256, request_json, "
                        "content_sha256, selected_by, idempotency_key, state, "
                        "version, created_at, updated_at) VALUES "
                        "(?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, "
                        "'selected', 1, ?, ?)",
                        (
                            selection_id,
                            project["id"],
                            work_item_id,
                            item["work_item_version_id"],
                            item["work_thread_id"],
                            item["generation"],
                            item["thread_version"],
                            project["context_version_id"],
                            planner["profile_version_id"],
                            configuration["configuration_version_id"],
                            source_revision,
                            environment_json,
                            environment_sha256,
                            request_json,
                            selection_sha256,
                            selected_by,
                            idempotency_key,
                            now,
                            now,
                        ),
                    )
                    connection.execute(
                        "INSERT INTO work_planning_events "
                        "(selection_id, sequence, kind, from_state, to_state, "
                        "metadata_json, actor_user_id, created_at) VALUES "
                        "(?, 1, 'work_planning.selected', NULL, 'selected', ?, ?, ?)",
                        (
                            selection_id,
                            canonical_json(
                                {
                                    "content_sha256": selection_sha256,
                                    "environment_sha256": environment_sha256,
                                }
                            ),
                            selected_by,
                            now,
                        ),
                    )
                    stored_id = selection_id
                    connection.commit()
            except (
                ConcurrentUpdateError,
                ConflictError,
                NotFoundError,
                StorageError,
                ValidationError,
            ):
                connection.rollback()
                raise
            except sqlite3.IntegrityError as exc:
                connection.rollback()
                raise ConflictError(
                    "work-planning selection could not be recorded"
                ) from exc
        return self.get_work_planning_selection(stored_id)

    @staticmethod
    def _planning_profile_spec(row: sqlite3.Row, *, role: str) -> AgentProfileSpec:
        try:
            spec = AgentProfileSpec.from_mapping(json.loads(row["spec_json"]))
        except (json.JSONDecodeError, TypeError, ValidationError) as exc:
            raise StorageError(f"stored {role} profile is invalid") from exc
        if spec.digest != row["content_sha256"]:
            raise StorageError(f"stored {role} profile digest does not match")
        return spec

    @staticmethod
    def _planning_configuration_spec(
        connection: sqlite3.Connection, configuration_version_id: str
    ) -> WorkflowConfigurationSpec:
        row = connection.execute(
            "SELECT spec_json FROM workflow_configuration_versions WHERE id = ?",
            (configuration_version_id,),
        ).fetchone()
        if row is None:
            raise StorageError("stored planning configuration is missing")
        try:
            spec = WorkflowConfigurationSpec.from_mapping(json.loads(row["spec_json"]))
        except (json.JSONDecodeError, TypeError, ValidationError) as exc:
            raise StorageError("stored planning configuration is invalid") from exc
        return spec

    @staticmethod
    def _planning_selection_row(
        connection: sqlite3.Connection, selection_id: str
    ) -> sqlite3.Row:
        row = connection.execute(
            "SELECT selection.*, project.krab_project_key AS project_key, "
            "context.version AS context_version, "
            "item_version.version AS work_item_version, "
            "planner_profile.name AS planner_profile_name, "
            "planner_version.version AS planner_profile_version, "
            "planner_version.krab_identity_id AS planner_identity_id, "
            "configuration.name AS configuration_name, "
            "configuration_version.version AS configuration_version, "
            "selector.handle AS selected_by_handle "
            "FROM work_planning_selections selection "
            "JOIN projects project ON project.id = selection.project_id "
            "JOIN project_context_versions context "
            "ON context.id = selection.context_version_id "
            "JOIN work_item_versions item_version "
            "ON item_version.id = selection.work_item_version_id "
            "JOIN agent_profile_versions planner_version "
            "ON planner_version.id = selection.planner_profile_version_id "
            "JOIN agent_profiles planner_profile "
            "ON planner_profile.id = planner_version.profile_id "
            "JOIN workflow_configuration_versions configuration_version "
            "ON configuration_version.id = selection.configuration_version_id "
            "JOIN workflow_configurations configuration "
            "ON configuration.id = configuration_version.configuration_id "
            "JOIN users selector ON selector.id = selection.selected_by "
            "WHERE selection.id = ?",
            (selection_id,),
        ).fetchone()
        if row is None:
            raise NotFoundError(f"work-planning selection not found: {selection_id}")
        return row

    @staticmethod
    def _planning_stale_reasons(
        connection: sqlite3.Connection, selection: sqlite3.Row
    ) -> list[str]:
        reasons: list[str] = []
        latest_context = connection.execute(
            "SELECT id FROM project_context_versions WHERE project_id = ? "
            "ORDER BY version DESC LIMIT 1",
            (selection["project_id"],),
        ).fetchone()
        if (
            latest_context is None
            or latest_context["id"] != selection["context_version_id"]
        ):
            reasons.append("project_context")
        latest_item = connection.execute(
            "SELECT id FROM work_item_versions WHERE work_item_id = ? "
            "ORDER BY version DESC LIMIT 1",
            (selection["work_item_id"],),
        ).fetchone()
        if (
            latest_item is None
            or latest_item["id"] != selection["work_item_version_id"]
        ):
            reasons.append("work_item")
        thread = connection.execute(
            "SELECT id, generation, state FROM work_threads "
            "WHERE work_item_id = ? ORDER BY generation DESC LIMIT 1",
            (selection["work_item_id"],),
        ).fetchone()
        if (
            thread is None
            or thread["id"] != selection["work_thread_id"]
            or thread["generation"] != selection["thread_generation"]
            or thread["state"] != "active"
        ):
            reasons.append("work_thread")
        latest_selection = connection.execute(
            "SELECT candidate.id FROM work_planning_selections candidate "
            "JOIN work_planning_events selected_event "
            "ON selected_event.selection_id = candidate.id "
            "AND selected_event.kind = 'work_planning.selected' "
            "WHERE candidate.work_item_id = ? AND candidate.work_thread_id = ? "
            "ORDER BY selected_event.id DESC LIMIT 1",
            (selection["work_item_id"], selection["work_thread_id"]),
        ).fetchone()
        if latest_selection is not None and latest_selection["id"] != selection["id"]:
            reasons.append("superseded_selection")
        planner = connection.execute(
            "SELECT profile.active, version.id FROM agent_profile_versions pinned "
            "JOIN agent_profiles profile ON profile.id = pinned.profile_id "
            "JOIN agent_profile_versions version ON version.profile_id = profile.id "
            "WHERE pinned.id = ? ORDER BY version.version DESC LIMIT 1",
            (selection["planner_profile_version_id"],),
        ).fetchone()
        if (
            planner is None
            or planner["active"] != 1
            or planner["id"] != selection["planner_profile_version_id"]
        ):
            reasons.append("planner_profile")
        configuration = connection.execute(
            "SELECT latest.id FROM workflow_configuration_versions pinned "
            "JOIN workflow_configuration_versions latest "
            "ON latest.configuration_id = pinned.configuration_id "
            "WHERE pinned.id = ? ORDER BY latest.version DESC LIMIT 1",
            (selection["configuration_version_id"],),
        ).fetchone()
        if (
            configuration is None
            or configuration["id"] != selection["configuration_version_id"]
        ):
            reasons.append("implementation_configuration")
        return reasons

    @classmethod
    def _require_current_planning_pins(
        cls, connection: sqlite3.Connection, selection: sqlite3.Row
    ) -> None:
        reasons = cls._planning_stale_reasons(connection, selection)
        if not reasons:
            return
        messages = {
            "project_context": "project context changed",
            "work_item": "work item version changed",
            "work_thread": "work thread generation or state changed",
            "superseded_selection": "work-planning selection was superseded",
            "planner_profile": "planner profile changed",
            "implementation_configuration": ("implementation configuration changed"),
        }
        raise ConflictError(messages[reasons[0]])

    @staticmethod
    def _planning_provenance(
        connection: sqlite3.Connection,
        selection: sqlite3.Row,
        *,
        author_run_id: str,
        author_attempt_id: str,
    ) -> dict[str, Any]:
        row = connection.execute(
            "SELECT run.id AS run_id, run.project_id, run.context_version_id, "
            "run.profile_version_id, run.work_item_version_id, "
            "run.work_thread_id, run.source_revision, run.state AS run_state, "
            "attempt.id AS attempt_id, attempt.run_id AS attempt_run_id, "
            "attempt.profile_version_id AS attempt_profile_version_id, "
            "attempt.source_revision AS attempt_source_revision, "
            "attempt.state AS attempt_state "
            "FROM runs run JOIN run_attempts attempt ON attempt.id = ? "
            "WHERE run.id = ?",
            (author_attempt_id, author_run_id),
        ).fetchone()
        if row is None or row["attempt_run_id"] != author_run_id:
            raise ConflictError("planning author run and attempt do not match")
        if row["run_state"] != "running" or row["attempt_state"] != "running":
            raise ConflictError("planning author attempt is not running")
        if (
            row["profile_version_id"] != selection["planner_profile_version_id"]
            or row["attempt_profile_version_id"]
            != selection["planner_profile_version_id"]
        ):
            raise ConflictError(
                "planning author does not use the pinned planner profile"
            )
        exact_fields = (
            ("project_id", "planning author belongs to another project"),
            ("context_version_id", "planning author context changed"),
            ("work_item_version_id", "planning author work item changed"),
            ("work_thread_id", "planning author work thread changed"),
            ("source_revision", "planning author source revision changed"),
        )
        for field, message in exact_fields:
            if row[field] != selection[field]:
                raise ConflictError(message)
        if row["attempt_source_revision"] != selection["source_revision"]:
            raise ConflictError("planning author attempt source revision changed")
        return {"run_id": author_run_id, "attempt_id": author_attempt_id}

    @staticmethod
    def _readiness_content(
        selection: sqlite3.Row,
        *,
        assessment: WorkReadinessAssessment,
        author_run_id: str,
        author_attempt_id: str,
    ) -> dict[str, Any]:
        return {
            "schema_version": 1,
            "selection": {
                "id": selection["id"],
                "version": selection["version"],
                "work_item_version_id": selection["work_item_version_id"],
                "context_version_id": selection["context_version_id"],
                "source_revision": selection["source_revision"],
                "environment_sha256": selection["environment_sha256"],
                "planner_profile_version_id": selection["planner_profile_version_id"],
            },
            "author": {
                "run_id": author_run_id,
                "attempt_id": author_attempt_id,
            },
            "assessment": assessment.to_dict(),
        }

    def record_work_readiness(
        self,
        selection_id: str,
        *,
        assessment: WorkReadinessAssessment,
        author_run_id: str,
        author_attempt_id: str,
        expected_selection_version: int,
    ) -> dict[str, Any]:
        selection_id = require_string(selection_id, field="selection_id", max_bytes=64)
        if not isinstance(assessment, WorkReadinessAssessment):
            raise ValidationError("assessment must be a WorkReadinessAssessment")
        author_run_id = require_string(
            author_run_id, field="author_run_id", max_bytes=64
        )
        author_attempt_id = require_string(
            author_attempt_id, field="author_attempt_id", max_bytes=64
        )
        self._planning_positive_integer(
            expected_selection_version, field="expected_selection_version"
        )
        assessment_id = self.new_id("wra")
        now = self.now()
        with self._connection() as connection:
            try:
                connection.execute("BEGIN IMMEDIATE")
                selection = self._planning_selection_row(connection, selection_id)
                if selection["version"] != expected_selection_version:
                    raise ConcurrentUpdateError(
                        f"work-planning selection version is {selection['version']}, "
                        f"expected {expected_selection_version}"
                    )
                if selection["state"] != "selected":
                    raise ConflictError(
                        "work-planning selection is not awaiting readiness"
                    )
                self._require_current_planning_pins(connection, selection)
                self._planning_provenance(
                    connection,
                    selection,
                    author_run_id=author_run_id,
                    author_attempt_id=author_attempt_id,
                )
                document = self._readiness_content(
                    selection,
                    assessment=assessment,
                    author_run_id=author_run_id,
                    author_attempt_id=author_attempt_id,
                )
                document_json = canonical_json(document)
                digest = content_sha256(document_json)
                target_state = (
                    "ready"
                    if assessment.verdict is WorkReadinessVerdict.WORK_READY
                    else "needs_refinement"
                )
                connection.execute(
                    "INSERT INTO work_readiness_assessments "
                    "(id, selection_id, selection_version, schema_version, "
                    "assessment_json, content_sha256, verdict, author_run_id, "
                    "author_attempt_id, created_at) "
                    "VALUES (?, ?, ?, 1, ?, ?, ?, ?, ?, ?)",
                    (
                        assessment_id,
                        selection_id,
                        expected_selection_version,
                        document_json,
                        digest,
                        assessment.verdict.value,
                        author_run_id,
                        author_attempt_id,
                        now,
                    ),
                )
                changed = connection.execute(
                    "UPDATE work_planning_selections SET state = ?, "
                    "version = version + 1, updated_at = ? "
                    "WHERE id = ? AND version = ? AND state = 'selected'",
                    (
                        target_state,
                        now,
                        selection_id,
                        expected_selection_version,
                    ),
                ).rowcount
                if changed != 1:
                    raise ConcurrentUpdateError(
                        "work-planning selection changed concurrently"
                    )
                connection.execute(
                    "INSERT INTO work_planning_events "
                    "(selection_id, sequence, kind, from_state, to_state, "
                    "metadata_json, actor_run_id, actor_attempt_id, created_at) "
                    "VALUES (?, ?, 'work_planning.readiness_recorded', "
                    "'selected', ?, ?, ?, ?, ?)",
                    (
                        selection_id,
                        expected_selection_version + 1,
                        target_state,
                        canonical_json(
                            {
                                "assessment_id": assessment_id,
                                "content_sha256": digest,
                                "verdict": assessment.verdict.value,
                            }
                        ),
                        author_run_id,
                        author_attempt_id,
                        now,
                    ),
                )
                connection.commit()
            except (
                ConcurrentUpdateError,
                ConflictError,
                NotFoundError,
                StorageError,
                ValidationError,
            ):
                connection.rollback()
                raise
            except sqlite3.IntegrityError as exc:
                connection.rollback()
                raise ConflictError(
                    "work-readiness assessment could not be recorded"
                ) from exc
        with self._read_snapshot() as connection:
            row = connection.execute(
                "SELECT * FROM work_readiness_assessments WHERE id = ?",
                (assessment_id,),
            ).fetchone()
            assert row is not None
            return self._planning_readiness_record(row)

    @staticmethod
    def _plan_content(
        selection: sqlite3.Row,
        *,
        sequence: int,
        readiness: sqlite3.Row,
        responds_to: Mapping[str, Any] | None,
        plan: WorkPlan,
        author_run_id: str,
        author_attempt_id: str,
    ) -> dict[str, Any]:
        return {
            "schema_version": 1,
            "selection": {
                "id": selection["id"],
                "version": selection["version"],
                "work_item_version_id": selection["work_item_version_id"],
                "context_version_id": selection["context_version_id"],
                "source_revision": selection["source_revision"],
                "environment_sha256": selection["environment_sha256"],
                "planner_profile_version_id": selection["planner_profile_version_id"],
            },
            "sequence": sequence,
            "responds_to": None if responds_to is None else dict(responds_to),
            "readiness": {
                "id": readiness["id"],
                "content_sha256": readiness["content_sha256"],
            },
            "author": {
                "run_id": author_run_id,
                "attempt_id": author_attempt_id,
            },
            "plan": plan.to_dict(),
        }

    def record_work_plan(
        self,
        selection_id: str,
        *,
        plan: WorkPlan,
        author_run_id: str,
        author_attempt_id: str,
        expected_selection_version: int,
    ) -> dict[str, Any]:
        selection_id = require_string(selection_id, field="selection_id", max_bytes=64)
        if not isinstance(plan, WorkPlan):
            raise ValidationError("plan must be a WorkPlan")
        author_run_id = require_string(
            author_run_id, field="author_run_id", max_bytes=64
        )
        author_attempt_id = require_string(
            author_attempt_id, field="author_attempt_id", max_bytes=64
        )
        self._planning_positive_integer(
            expected_selection_version, field="expected_selection_version"
        )
        plan_id = self.new_id("wpl")
        now = self.now()
        with self._connection() as connection:
            try:
                connection.execute("BEGIN IMMEDIATE")
                selection = self._planning_selection_row(connection, selection_id)
                if selection["version"] != expected_selection_version:
                    raise ConcurrentUpdateError(
                        f"work-planning selection version is {selection['version']}, "
                        f"expected {expected_selection_version}"
                    )
                if selection["state"] == "needs_refinement":
                    raise ConflictError("work plan requires a work_ready assessment")
                if selection["state"] not in {"ready", "changes_requested"}:
                    raise ConflictError(
                        "work-planning selection is not awaiting a plan"
                    )
                self._require_current_planning_pins(connection, selection)
                self._planning_provenance(
                    connection,
                    selection,
                    author_run_id=author_run_id,
                    author_attempt_id=author_attempt_id,
                )
                readiness = connection.execute(
                    "SELECT * FROM work_readiness_assessments WHERE selection_id = ?",
                    (selection_id,),
                ).fetchone()
                if readiness is None or readiness["verdict"] != "work_ready":
                    raise ConflictError("work plan requires a work_ready assessment")
                previous = connection.execute(
                    "SELECT plan.id, plan.content_sha256 AS plan_sha256, "
                    "disposition.id AS disposition_id, "
                    "disposition.content_sha256 AS disposition_sha256, "
                    "disposition.decision "
                    "FROM work_plans plan LEFT JOIN work_plan_dispositions disposition "
                    "ON disposition.plan_id = plan.id "
                    "WHERE plan.selection_id = ? "
                    "ORDER BY plan.sequence DESC LIMIT 1",
                    (selection_id,),
                ).fetchone()
                if selection["state"] == "changes_requested" and (
                    previous is None
                    or previous["decision"] != "changes_requested"
                    or previous["disposition_id"] is None
                ):
                    raise StorageError(
                        "changes-requested selection lacks its exact disposition"
                    )
                sequence = (
                    1
                    if previous is None
                    else connection.execute(
                        "SELECT MAX(sequence) + 1 FROM work_plans "
                        "WHERE selection_id = ?",
                        (selection_id,),
                    ).fetchone()[0]
                )
                configuration = self._planning_configuration_spec(
                    connection, selection["configuration_version_id"]
                )
                if sequence > configuration.max_correction_rounds + 1:
                    raise ConflictError("work-plan correction limit reached")
                responds_to = (
                    None
                    if previous is None
                    else {
                        "plan_id": previous["id"],
                        "plan_sha256": previous["plan_sha256"],
                        "disposition_id": previous["disposition_id"],
                        "disposition_sha256": previous["disposition_sha256"],
                    }
                )
                document = self._plan_content(
                    selection,
                    sequence=sequence,
                    readiness=readiness,
                    responds_to=responds_to,
                    plan=plan,
                    author_run_id=author_run_id,
                    author_attempt_id=author_attempt_id,
                )
                document_json = canonical_json(document)
                digest = content_sha256(document_json)
                connection.execute(
                    "INSERT INTO work_plans "
                    "(id, selection_id, sequence, selection_version, "
                    "readiness_assessment_id, schema_version, plan_json, "
                    "content_sha256, author_run_id, author_attempt_id, created_at) "
                    "VALUES (?, ?, ?, ?, ?, 1, ?, ?, ?, ?, ?)",
                    (
                        plan_id,
                        selection_id,
                        sequence,
                        expected_selection_version,
                        readiness["id"],
                        document_json,
                        digest,
                        author_run_id,
                        author_attempt_id,
                        now,
                    ),
                )
                from_state = selection["state"]
                changed = connection.execute(
                    "UPDATE work_planning_selections SET state = 'planned', "
                    "version = version + 1, updated_at = ? "
                    "WHERE id = ? AND version = ? AND state = ?",
                    (
                        now,
                        selection_id,
                        expected_selection_version,
                        from_state,
                    ),
                ).rowcount
                if changed != 1:
                    raise ConcurrentUpdateError(
                        "work-planning selection changed concurrently"
                    )
                connection.execute(
                    "INSERT INTO work_planning_events "
                    "(selection_id, sequence, kind, from_state, to_state, "
                    "metadata_json, actor_run_id, actor_attempt_id, created_at) "
                    "VALUES (?, ?, 'work_planning.plan_recorded', ?, 'planned', "
                    "?, ?, ?, ?)",
                    (
                        selection_id,
                        expected_selection_version + 1,
                        from_state,
                        canonical_json(
                            {
                                "plan_id": plan_id,
                                "plan_sequence": sequence,
                                "content_sha256": digest,
                            }
                        ),
                        author_run_id,
                        author_attempt_id,
                        now,
                    ),
                )
                connection.commit()
            except (
                ConcurrentUpdateError,
                ConflictError,
                NotFoundError,
                StorageError,
                ValidationError,
            ):
                connection.rollback()
                raise
            except sqlite3.IntegrityError as exc:
                connection.rollback()
                raise ConflictError("work plan could not be recorded") from exc
        with self._read_snapshot() as connection:
            row = connection.execute(
                "SELECT * FROM work_plans WHERE id = ?", (plan_id,)
            ).fetchone()
            assert row is not None
            return self._planning_plan_record(row)

    @staticmethod
    def _disposition_content(
        selection: sqlite3.Row,
        *,
        plan: sqlite3.Row,
        disposition: WorkPlanDisposition,
        recorded_by: str,
    ) -> dict[str, Any]:
        return {
            "schema_version": 1,
            "selection": {
                "id": selection["id"],
                "version": selection["version"],
                "work_item_version_id": selection["work_item_version_id"],
                "context_version_id": selection["context_version_id"],
                "source_revision": selection["source_revision"],
                "environment_sha256": selection["environment_sha256"],
            },
            "plan": {
                "id": plan["id"],
                "sequence": plan["sequence"],
                "content_sha256": plan["content_sha256"],
            },
            "recorded_by": recorded_by,
            "disposition": disposition.to_dict(),
        }

    def record_work_plan_disposition(
        self,
        selection_id: str,
        *,
        plan_id: str,
        plan_sha256: str,
        disposition: WorkPlanDisposition,
        expected_selection_version: int,
        recorded_by: str,
    ) -> dict[str, Any]:
        selection_id = require_string(selection_id, field="selection_id", max_bytes=64)
        plan_id = require_string(plan_id, field="plan_id", max_bytes=64)
        if (
            not isinstance(plan_sha256, str)
            or re.fullmatch(r"[0-9a-f]{64}", plan_sha256) is None
        ):
            raise ValidationError("plan_sha256 must be a lowercase SHA-256 digest")
        if not isinstance(disposition, WorkPlanDisposition):
            raise ValidationError("disposition must be a WorkPlanDisposition")
        self._planning_positive_integer(
            expected_selection_version, field="expected_selection_version"
        )
        recorded_by = require_string(recorded_by, field="recorded_by", max_bytes=64)
        disposition_id = self.new_id("wpd")
        now = self.now()
        with self._connection() as connection:
            try:
                connection.execute("BEGIN IMMEDIATE")
                self._active_user(
                    connection, recorded_by, role="work-plan disposition actor"
                )
                selection = self._planning_selection_row(connection, selection_id)
                if selection["version"] != expected_selection_version:
                    raise ConcurrentUpdateError(
                        f"work-planning selection version is {selection['version']}, "
                        f"expected {expected_selection_version}"
                    )
                if selection["state"] != "planned":
                    raise ConflictError(
                        "work-planning selection is not awaiting disposition"
                    )
                self._require_current_planning_pins(connection, selection)
                self._require_planning_authority(
                    connection,
                    project_id=selection["project_id"],
                    user_id=recorded_by,
                    capability="disposition",
                )
                current_plan = connection.execute(
                    "SELECT * FROM work_plans WHERE selection_id = ? "
                    "ORDER BY sequence DESC LIMIT 1",
                    (selection_id,),
                ).fetchone()
                if (
                    current_plan is None
                    or current_plan["id"] != plan_id
                    or current_plan["content_sha256"] != plan_sha256
                ):
                    raise ConflictError("disposition must bind the exact current plan")
                self_review = connection.execute(
                    "SELECT 1 FROM user_krab_bindings "
                    "WHERE user_id = ? AND krab_identity_id = ?",
                    (recorded_by, selection["planner_identity_id"]),
                ).fetchone()
                if self_review is not None:
                    raise ConflictError(
                        "planner identity cannot disposition its own plan"
                    )
                document = self._disposition_content(
                    selection,
                    plan=current_plan,
                    disposition=disposition,
                    recorded_by=recorded_by,
                )
                document_json = canonical_json(document)
                digest = content_sha256(document_json)
                connection.execute(
                    "INSERT INTO work_plan_dispositions "
                    "(id, selection_id, plan_id, selection_version, "
                    "schema_version, disposition_json, content_sha256, decision, "
                    "recorded_by, created_at) "
                    "VALUES (?, ?, ?, ?, 1, ?, ?, ?, ?, ?)",
                    (
                        disposition_id,
                        selection_id,
                        plan_id,
                        expected_selection_version,
                        document_json,
                        digest,
                        disposition.decision.value,
                        recorded_by,
                        now,
                    ),
                )
                target_state = disposition.decision.value
                changed = connection.execute(
                    "UPDATE work_planning_selections SET state = ?, "
                    "version = version + 1, updated_at = ? "
                    "WHERE id = ? AND version = ? AND state = 'planned'",
                    (
                        target_state,
                        now,
                        selection_id,
                        expected_selection_version,
                    ),
                ).rowcount
                if changed != 1:
                    raise ConcurrentUpdateError(
                        "work-planning selection changed concurrently"
                    )
                event_kind = (
                    "work_planning.approved"
                    if disposition.decision is WorkPlanDecision.APPROVED
                    else "work_planning.changes_requested"
                )
                connection.execute(
                    "INSERT INTO work_planning_events "
                    "(selection_id, sequence, kind, from_state, to_state, "
                    "metadata_json, actor_user_id, created_at) "
                    "VALUES (?, ?, ?, 'planned', ?, ?, ?, ?)",
                    (
                        selection_id,
                        expected_selection_version + 1,
                        event_kind,
                        target_state,
                        canonical_json(
                            {
                                "disposition_id": disposition_id,
                                "plan_id": plan_id,
                                "plan_sha256": plan_sha256,
                                "content_sha256": digest,
                                "decision": disposition.decision.value,
                            }
                        ),
                        recorded_by,
                        now,
                    ),
                )
                connection.commit()
            except (
                ConcurrentUpdateError,
                ConflictError,
                NotFoundError,
                StorageError,
                ValidationError,
            ):
                connection.rollback()
                raise
            except sqlite3.IntegrityError as exc:
                connection.rollback()
                raise ConflictError(
                    "work-plan disposition could not be recorded"
                ) from exc
        with self._read_snapshot() as connection:
            row = connection.execute(
                "SELECT disposition.*, user.handle AS recorded_by_handle "
                "FROM work_plan_dispositions disposition "
                "JOIN users user ON user.id = disposition.recorded_by "
                "WHERE disposition.id = ?",
                (disposition_id,),
            ).fetchone()
            assert row is not None
            return self._planning_disposition_record(row)

    @staticmethod
    def _planning_readiness_record(row: sqlite3.Row) -> dict[str, Any]:
        try:
            document = json.loads(row["assessment_json"])
            assessment = document["assessment"]
        except (json.JSONDecodeError, KeyError, TypeError) as exc:
            raise StorageError("stored work-readiness assessment is invalid") from exc
        return {
            "id": row["id"],
            "selection_id": row["selection_id"],
            "selection_version": row["selection_version"],
            "content_sha256": row["content_sha256"],
            "verdict": row["verdict"],
            "assessment": assessment,
            "author_run_id": row["author_run_id"],
            "author_attempt_id": row["author_attempt_id"],
            "created_at": row["created_at"],
        }

    @staticmethod
    def _planning_plan_record(row: sqlite3.Row) -> dict[str, Any]:
        try:
            document = json.loads(row["plan_json"])
            plan = document["plan"]
            responds_to = document.get("responds_to")
            if responds_to is not None and not isinstance(responds_to, dict):
                raise TypeError
        except (json.JSONDecodeError, KeyError, TypeError) as exc:
            raise StorageError("stored work plan is invalid") from exc
        return {
            "id": row["id"],
            "selection_id": row["selection_id"],
            "sequence": row["sequence"],
            "selection_version": row["selection_version"],
            "readiness_assessment_id": row["readiness_assessment_id"],
            "content_sha256": row["content_sha256"],
            "plan": plan,
            "responds_to": responds_to,
            "author_run_id": row["author_run_id"],
            "author_attempt_id": row["author_attempt_id"],
            "created_at": row["created_at"],
        }

    @staticmethod
    def _planning_disposition_record(row: sqlite3.Row) -> dict[str, Any]:
        try:
            document = json.loads(row["disposition_json"])
            disposition = document["disposition"]
        except (json.JSONDecodeError, KeyError, TypeError) as exc:
            raise StorageError("stored work-plan disposition is invalid") from exc
        result = {
            "id": row["id"],
            "selection_id": row["selection_id"],
            "plan_id": row["plan_id"],
            "selection_version": row["selection_version"],
            "content_sha256": row["content_sha256"],
            "decision": row["decision"],
            "disposition": disposition,
            "recorded_by": row["recorded_by"],
            "created_at": row["created_at"],
        }
        if "recorded_by_handle" in set(row.keys()):
            result["recorded_by"] = row["recorded_by_handle"]
            result["recorded_by_id"] = row["recorded_by"]
        return result

    def get_work_planning_selection(self, selection_id: str) -> dict[str, Any]:
        selection_id = require_string(selection_id, field="selection_id", max_bytes=64)
        with self._read_snapshot() as connection:
            row = self._planning_selection_row(connection, selection_id)
            result = self._planning_selection_record(connection, row)
        return result

    def _planning_selection_record(
        self, connection: sqlite3.Connection, row: sqlite3.Row
    ) -> dict[str, Any]:
        try:
            request = json.loads(row["request_json"])
            environment = json.loads(row["environment_json"])
        except (json.JSONDecodeError, TypeError) as exc:
            raise StorageError("stored work-planning selection is invalid") from exc
        readiness_row = connection.execute(
            "SELECT * FROM work_readiness_assessments WHERE selection_id = ?",
            (row["id"],),
        ).fetchone()
        plan_rows = connection.execute(
            "SELECT * FROM work_plans WHERE selection_id = ? ORDER BY sequence",
            (row["id"],),
        ).fetchall()
        disposition_rows = connection.execute(
            "SELECT disposition.*, user.handle AS recorded_by_handle "
            "FROM work_plan_dispositions disposition "
            "JOIN users user ON user.id = disposition.recorded_by "
            "WHERE disposition.selection_id = ? ORDER BY disposition.created_at, "
            "disposition.id",
            (row["id"],),
        ).fetchall()
        events = connection.execute(
            "SELECT event.sequence, event.kind, event.from_state, event.to_state, "
            "event.metadata_json, user.handle AS actor_user, "
            "event.actor_run_id, event.actor_attempt_id, event.created_at "
            "FROM work_planning_events event LEFT JOIN users user "
            "ON user.id = event.actor_user_id WHERE event.selection_id = ? "
            "ORDER BY event.sequence",
            (row["id"],),
        ).fetchall()
        readiness_record = (
            None
            if readiness_row is None
            else self._planning_readiness_record(readiness_row)
        )
        plans = [self._planning_plan_record(plan_row) for plan_row in plan_rows]
        dispositions = [
            self._planning_disposition_record(disposition_row)
            for disposition_row in disposition_rows
        ]
        dispositions_by_plan = {item["plan_id"]: item for item in dispositions}
        for item in plans:
            item["disposition"] = dispositions_by_plan.get(item["id"])
        current_plan = plans[-1] if plans else None
        current_disposition = (
            None
            if current_plan is None
            else dispositions_by_plan.get(current_plan["id"])
        )
        stale_reasons = self._planning_stale_reasons(connection, row)
        approval_effective = bool(
            row["state"] == "approved"
            and current_disposition is not None
            and current_disposition["decision"] == "approved"
            and not stale_reasons
        )
        event_records: list[dict[str, Any]] = []
        for event in events:
            try:
                metadata = json.loads(event["metadata_json"])
            except (json.JSONDecodeError, TypeError) as exc:
                raise StorageError("stored work-planning event is invalid") from exc
            event_records.append(
                {
                    "sequence": event["sequence"],
                    "kind": event["kind"],
                    "from_state": event["from_state"],
                    "to_state": event["to_state"],
                    "metadata": metadata,
                    "actor_user": event["actor_user"],
                    "actor_run_id": event["actor_run_id"],
                    "actor_attempt_id": event["actor_attempt_id"],
                    "created_at": event["created_at"],
                }
            )
        return {
            "id": row["id"],
            "project_key": row["project_key"],
            "work_item_id": row["work_item_id"],
            "work_item_version_id": row["work_item_version_id"],
            "work_item_version": row["work_item_version"],
            "work_thread_id": row["work_thread_id"],
            "thread_generation": row["thread_generation"],
            "thread_version": row["thread_version"],
            "context_version_id": row["context_version_id"],
            "context_version": row["context_version"],
            "planner_profile_name": row["planner_profile_name"],
            "planner_profile_version_id": row["planner_profile_version_id"],
            "planner_profile_version": row["planner_profile_version"],
            "configuration_name": row["configuration_name"],
            "configuration_version_id": row["configuration_version_id"],
            "configuration_version": row["configuration_version"],
            "source_revision": row["source_revision"],
            "environment": environment,
            "environment_sha256": row["environment_sha256"],
            "content_sha256": row["content_sha256"],
            "request": request,
            "selected_by": row["selected_by_handle"],
            "idempotency_key": row["idempotency_key"],
            "state": row["state"],
            "version": row["version"],
            "readiness": readiness_record,
            "plans": plans,
            "current_plan": current_plan,
            "current_disposition": current_disposition,
            "stale_reasons": stale_reasons,
            "approval_effective": approval_effective,
            "events": event_records,
            "created_at": row["created_at"],
            "updated_at": row["updated_at"],
        }

    def list_work_planning_selections(
        self,
        project_key: str,
        *,
        state: str | None = None,
        limit: int = MAX_WORK_PLANNING_SELECTIONS,
    ) -> list[dict[str, Any]]:
        project_key = validate_project_key(project_key)
        if (
            isinstance(limit, bool)
            or not isinstance(limit, int)
            or not 1 <= limit <= MAX_WORK_PLANNING_SELECTIONS
        ):
            raise ValidationError(
                f"limit must be between 1 and {MAX_WORK_PLANNING_SELECTIONS} selections"
            )
        valid_states = {
            "selected",
            "needs_refinement",
            "ready",
            "planned",
            "changes_requested",
            "approved",
        }
        if state is not None and state not in valid_states:
            raise ValidationError("work-planning state is invalid")
        with self._read_snapshot() as connection:
            project = connection.execute(
                "SELECT id FROM projects WHERE krab_project_key = ?",
                (project_key,),
            ).fetchone()
            if project is None:
                raise NotFoundError(f"project not found: {project_key}")
            if state is None:
                rows = connection.execute(
                    "SELECT selection.id FROM work_planning_selections selection "
                    "JOIN work_planning_events selected_event "
                    "ON selected_event.selection_id = selection.id "
                    "AND selected_event.kind = 'work_planning.selected' "
                    "WHERE selection.project_id = ? "
                    "ORDER BY selected_event.id DESC LIMIT ?",
                    (project["id"], limit),
                ).fetchall()
            else:
                rows = connection.execute(
                    "SELECT selection.id FROM work_planning_selections selection "
                    "JOIN work_planning_events selected_event "
                    "ON selected_event.selection_id = selection.id "
                    "AND selected_event.kind = 'work_planning.selected' "
                    "WHERE selection.project_id = ? AND selection.state = ? "
                    "ORDER BY selected_event.id DESC LIMIT ?",
                    (project["id"], state, limit),
                ).fetchall()
            return [
                self._planning_selection_record(
                    connection,
                    self._planning_selection_row(connection, item["id"]),
                )
                for item in rows
            ]
