from __future__ import annotations

from collections.abc import Mapping
from dataclasses import dataclass
from enum import StrEnum
from typing import Any

from .domain import ValidationError, canonical_json, content_sha256, require_string

WORK_READINESS_SCHEMA_VERSION = 1
WORK_PLAN_SCHEMA_VERSION = 1
WORK_PLAN_DISPOSITION_SCHEMA_VERSION = 1
MAX_WORK_READINESS_BYTES = 24 * 1024
MAX_WORK_PLAN_BYTES = 64 * 1024
MAX_WORK_PLAN_DISPOSITION_BYTES = 24 * 1024


def _schema_version(value: object, *, expected: int) -> int:
    if isinstance(value, bool) or value != expected:
        raise ValidationError(f"schema_version must be {expected}")
    return expected


def _strict_fields(value: Mapping[str, Any], *, name: str, fields: set[str]) -> None:
    if not isinstance(value, dict):
        raise ValidationError(f"{name} must be an object")
    unknown = set(value) - fields
    if unknown:
        raise ValidationError(
            f"{name} contains unknown fields: " + ", ".join(sorted(unknown))
        )
    missing = fields - set(value)
    if missing:
        raise ValidationError(
            f"{name} is missing fields: " + ", ".join(sorted(missing))
        )


def _text(value: object, *, field: str, max_bytes: int) -> str:
    result = require_string(value, field=field, max_bytes=max_bytes)
    if not result.strip():
        raise ValidationError(f"{field} must not be blank")
    return result


def _entries(
    value: object,
    *,
    field: str,
    maximum: int = 32,
    item_bytes: int = 4096,
    required: bool = False,
) -> tuple[str, ...]:
    if not isinstance(value, (list, tuple)) or len(value) > maximum:
        raise ValidationError(f"{field} must be a list of at most {maximum} entries")
    result = tuple(
        _text(entry, field=f"{field} entry", max_bytes=item_bytes) for entry in value
    )
    if required and not result:
        raise ValidationError(f"{field} must contain at least one entry")
    if len(set(result)) != len(result):
        raise ValidationError(f"{field} entries must be unique")
    return result


def _bounded(canonical: str, *, maximum: int, name: str) -> None:
    if len(canonical.encode("utf-8")) > maximum:
        raise ValidationError(f"{name} exceeds {maximum} UTF-8 bytes")


class WorkReadinessVerdict(StrEnum):
    WORK_READY = "work_ready"
    NEEDS_REFINEMENT = "needs_refinement"


@dataclass(frozen=True)
class WorkReadinessAssessment:
    schema_version: int
    verdict: WorkReadinessVerdict
    rationale: str
    missing_information: tuple[str, ...]

    def __post_init__(self) -> None:
        _schema_version(self.schema_version, expected=WORK_READINESS_SCHEMA_VERSION)
        try:
            verdict = WorkReadinessVerdict(self.verdict)
        except (TypeError, ValueError) as exc:
            raise ValidationError("readiness verdict is invalid") from exc
        object.__setattr__(self, "verdict", verdict)
        object.__setattr__(
            self,
            "rationale",
            _text(self.rationale, field="rationale", max_bytes=8192),
        )
        missing = _entries(
            self.missing_information,
            field="missing_information",
            maximum=32,
            item_bytes=2048,
        )
        if verdict is WorkReadinessVerdict.WORK_READY and missing:
            raise ValidationError(
                "work_ready assessment cannot list missing information"
            )
        if verdict is WorkReadinessVerdict.NEEDS_REFINEMENT and not missing:
            raise ValidationError(
                "needs_refinement assessment requires missing information"
            )
        object.__setattr__(self, "missing_information", missing)
        _bounded(
            self.canonical,
            maximum=MAX_WORK_READINESS_BYTES,
            name="work-readiness assessment",
        )

    @classmethod
    def from_mapping(cls, value: Mapping[str, Any]) -> WorkReadinessAssessment:
        fields = {
            "schema_version",
            "verdict",
            "rationale",
            "missing_information",
        }
        _strict_fields(value, name="work-readiness assessment", fields=fields)
        return cls(
            schema_version=_schema_version(
                value["schema_version"], expected=WORK_READINESS_SCHEMA_VERSION
            ),
            verdict=value["verdict"],  # type: ignore[arg-type]
            rationale=value["rationale"],  # type: ignore[arg-type]
            missing_information=value["missing_information"],  # type: ignore[arg-type]
        )

    def to_dict(self) -> dict[str, Any]:
        return {
            "schema_version": self.schema_version,
            "verdict": self.verdict.value,
            "rationale": self.rationale,
            "missing_information": list(self.missing_information),
        }

    @property
    def canonical(self) -> str:
        return canonical_json(self.to_dict())

    @property
    def digest(self) -> str:
        return content_sha256(self.canonical)


@dataclass(frozen=True)
class WorkPlan:
    schema_version: int
    scope: tuple[str, ...]
    exclusions: tuple[str, ...]
    intended_changes: tuple[str, ...]
    affected_components: tuple[str, ...]
    red_tests: tuple[str, ...]
    happy_path_checks: tuple[str, ...]
    sad_path_checks: tuple[str, ...]
    required_evidence: tuple[str, ...]
    dependencies: tuple[str, ...]
    sequencing: tuple[str, ...]
    risks: tuple[str, ...]
    assumptions: tuple[str, ...]
    unresolved_questions: tuple[str, ...]
    external_effects: tuple[str, ...]

    def __post_init__(self) -> None:
        _schema_version(self.schema_version, expected=WORK_PLAN_SCHEMA_VERSION)
        required = {
            "scope",
            "intended_changes",
            "affected_components",
            "red_tests",
            "happy_path_checks",
            "sad_path_checks",
            "required_evidence",
            "sequencing",
        }
        for field in (
            "scope",
            "exclusions",
            "intended_changes",
            "affected_components",
            "red_tests",
            "happy_path_checks",
            "sad_path_checks",
            "required_evidence",
            "dependencies",
            "sequencing",
            "risks",
            "assumptions",
            "unresolved_questions",
            "external_effects",
        ):
            object.__setattr__(
                self,
                field,
                _entries(
                    getattr(self, field),
                    field=field,
                    maximum=64,
                    item_bytes=4096,
                    required=field in required,
                ),
            )
        _bounded(self.canonical, maximum=MAX_WORK_PLAN_BYTES, name="work plan")

    @classmethod
    def from_mapping(cls, value: Mapping[str, Any]) -> WorkPlan:
        fields = {
            "schema_version",
            "scope",
            "exclusions",
            "intended_changes",
            "affected_components",
            "red_tests",
            "happy_path_checks",
            "sad_path_checks",
            "required_evidence",
            "dependencies",
            "sequencing",
            "risks",
            "assumptions",
            "unresolved_questions",
            "external_effects",
        }
        _strict_fields(value, name="work plan", fields=fields)
        return cls(
            schema_version=_schema_version(
                value["schema_version"], expected=WORK_PLAN_SCHEMA_VERSION
            ),
            scope=value["scope"],  # type: ignore[arg-type]
            exclusions=value["exclusions"],  # type: ignore[arg-type]
            intended_changes=value["intended_changes"],  # type: ignore[arg-type]
            affected_components=value["affected_components"],  # type: ignore[arg-type]
            red_tests=value["red_tests"],  # type: ignore[arg-type]
            happy_path_checks=value["happy_path_checks"],  # type: ignore[arg-type]
            sad_path_checks=value["sad_path_checks"],  # type: ignore[arg-type]
            required_evidence=value["required_evidence"],  # type: ignore[arg-type]
            dependencies=value["dependencies"],  # type: ignore[arg-type]
            sequencing=value["sequencing"],  # type: ignore[arg-type]
            risks=value["risks"],  # type: ignore[arg-type]
            assumptions=value["assumptions"],  # type: ignore[arg-type]
            unresolved_questions=value["unresolved_questions"],  # type: ignore[arg-type]
            external_effects=value["external_effects"],  # type: ignore[arg-type]
        )

    def to_dict(self) -> dict[str, Any]:
        return {
            "schema_version": self.schema_version,
            "scope": list(self.scope),
            "exclusions": list(self.exclusions),
            "intended_changes": list(self.intended_changes),
            "affected_components": list(self.affected_components),
            "red_tests": list(self.red_tests),
            "happy_path_checks": list(self.happy_path_checks),
            "sad_path_checks": list(self.sad_path_checks),
            "required_evidence": list(self.required_evidence),
            "dependencies": list(self.dependencies),
            "sequencing": list(self.sequencing),
            "risks": list(self.risks),
            "assumptions": list(self.assumptions),
            "unresolved_questions": list(self.unresolved_questions),
            "external_effects": list(self.external_effects),
        }

    @property
    def canonical(self) -> str:
        return canonical_json(self.to_dict())

    @property
    def digest(self) -> str:
        return content_sha256(self.canonical)


class WorkPlanDecision(StrEnum):
    APPROVED = "approved"
    CHANGES_REQUESTED = "changes_requested"


@dataclass(frozen=True)
class WorkPlanDisposition:
    schema_version: int
    decision: WorkPlanDecision
    summary: str
    details: tuple[str, ...]

    def __post_init__(self) -> None:
        _schema_version(
            self.schema_version, expected=WORK_PLAN_DISPOSITION_SCHEMA_VERSION
        )
        try:
            decision = WorkPlanDecision(self.decision)
        except (TypeError, ValueError) as exc:
            raise ValidationError("plan disposition decision is invalid") from exc
        object.__setattr__(self, "decision", decision)
        object.__setattr__(
            self,
            "summary",
            _text(self.summary, field="summary", max_bytes=8192),
        )
        details = _entries(self.details, field="details", maximum=32, item_bytes=2048)
        if decision is WorkPlanDecision.CHANGES_REQUESTED and not details:
            raise ValidationError("changes_requested disposition must be actionable")
        object.__setattr__(self, "details", details)
        _bounded(
            self.canonical,
            maximum=MAX_WORK_PLAN_DISPOSITION_BYTES,
            name="work-plan disposition",
        )

    @classmethod
    def from_mapping(cls, value: Mapping[str, Any]) -> WorkPlanDisposition:
        fields = {"schema_version", "decision", "summary", "details"}
        _strict_fields(value, name="work-plan disposition", fields=fields)
        return cls(
            schema_version=_schema_version(
                value["schema_version"],
                expected=WORK_PLAN_DISPOSITION_SCHEMA_VERSION,
            ),
            decision=value["decision"],  # type: ignore[arg-type]
            summary=value["summary"],  # type: ignore[arg-type]
            details=value["details"],  # type: ignore[arg-type]
        )

    def to_dict(self) -> dict[str, Any]:
        return {
            "schema_version": self.schema_version,
            "decision": self.decision.value,
            "summary": self.summary,
            "details": list(self.details),
        }

    @property
    def canonical(self) -> str:
        return canonical_json(self.to_dict())

    @property
    def digest(self) -> str:
        return content_sha256(self.canonical)
