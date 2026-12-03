from __future__ import annotations

import argparse
import io
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
import threading
from contextlib import redirect_stderr, redirect_stdout
from pathlib import Path

COMMIT_RE = re.compile(r"^[0-9a-f]{40}$")
REPLY_SCHEMA = {
    "oneOf": [
        {"type": "null"},
        {"type": "string", "pattern": "^itm_[0-9a-f]{32}$"},
    ]
}


def parse_args() -> argparse.Namespace:
    repository = Path(__file__).resolve().parents[1]
    default_source = repository.parent / "imitation-krab" / "src"
    parser = argparse.ArgumentParser(
        description="Exercise interaction transport against a live imitation-krab API"
    )
    parser.add_argument(
        "--krab-source",
        type=Path,
        default=default_source,
        help="path to the imitation-krab src directory",
    )
    parser.add_argument(
        "--krab-schema",
        type=int,
        choices=(7, 8, 9, 10),
        default=7,
        help="explicit Krab wire-schema contract to exercise",
    )
    parser.add_argument(
        "--expected-source-commit",
        help="require one exact clean imitation-krab source commit",
    )
    return parser.parse_args()


def _verify_source_commit(krab_source: Path, expected: str | None) -> str | None:
    if expected is None:
        return None
    if COMMIT_RE.fullmatch(expected) is None:
        raise RuntimeError("expected source commit must be a full Git commit")
    git_raw = shutil.which("git")
    if git_raw is None:
        raise RuntimeError("Git is required to verify the Krab source commit")
    git = str(Path(git_raw).resolve())
    completed = subprocess.run(  # noqa: S603 - fixed read-only Git proof argv
        [git, "-C", str(krab_source), "rev-parse", "HEAD"],
        check=False,
        capture_output=True,
        text=True,
        timeout=10,
    )
    observed = completed.stdout.strip()
    if completed.returncode != 0 or COMMIT_RE.fullmatch(observed) is None:
        raise RuntimeError("could not resolve the Krab source commit")
    if observed != expected:
        raise RuntimeError("Krab source commit does not match the expected commit")
    status = subprocess.run(  # noqa: S603 - fixed read-only Git proof argv
        [git, "-C", str(krab_source), "status", "--porcelain", "--untracked-files=all"],
        check=False,
        capture_output=True,
        text=True,
        timeout=10,
    )
    if status.returncode != 0:
        raise RuntimeError("could not inspect the Krab source checkout")
    if status.stdout:
        raise RuntimeError("Krab source checkout is not clean")
    return observed


def _verify_published_reply_schema(krab_source: Path, schema: int) -> str:
    schema_path = krab_source.parent / "schemas" / "v1" / "resources.schema.json"
    try:
        document = json.loads(schema_path.read_text(encoding="utf-8"))
        definitions = document["$defs"]
        metadata = {
            name: definitions[name]["properties"]["trusted_metadata"]
            for name in ("item", "event", "activity_event")
        }
    except (OSError, json.JSONDecodeError, KeyError, TypeError) as exc:
        raise RuntimeError("invalid published Krab resource schema") from exc

    for name, value in metadata.items():
        if not isinstance(value, dict):
            raise RuntimeError(f"invalid published Krab {name} metadata schema")
        if not isinstance(value.get("required"), list) or not isinstance(
            value.get("properties"), dict
        ):
            raise RuntimeError(f"invalid published Krab {name} metadata schema")

    activity = metadata["activity_event"]
    if (
        "in_reply_to_item_id" in activity["required"]
        or "in_reply_to_item_id" in activity["properties"]
    ):
        raise RuntimeError("published Krab activity schema exposes reply metadata")

    private = (metadata["item"], metadata["event"])
    if schema == 7:
        if any(
            "in_reply_to_item_id" in value["required"]
            or "in_reply_to_item_id" in value["properties"]
            for value in private
        ):
            raise RuntimeError("published Krab schema-7 reply contract changed")
        return "legacy_absent"
    if any(
        "in_reply_to_item_id" not in value["required"]
        or value["properties"].get("in_reply_to_item_id") != REPLY_SCHEMA
        for value in private
    ):
        raise RuntimeError("published Krab schema-8 reply contract changed")
    return "required_nullable_private_only"


def _verify_published_atomic_schemas(krab_source: Path, schema: int) -> str:
    if schema < 9:
        return "not_available"
    schema_root = krab_source.parent / "schemas" / "v1"
    try:
        resources = json.loads(
            (schema_root / "resources.schema.json").read_text(encoding="utf-8")
        )
        submission = json.loads(
            (schema_root / "submission-result.schema.json").read_text(encoding="utf-8")
        )
        review = json.loads(
            (schema_root / "review-result.schema.json").read_text(encoding="utf-8")
        )
        claim_statuses = resources["$defs"]["claim"]["properties"]["trusted_metadata"][
            "properties"
        ]["status"]["enum"]
    except (OSError, json.JSONDecodeError, KeyError, TypeError) as exc:
        raise RuntimeError("invalid published Krab atomic-review schema") from exc
    if claim_statuses != [
        "available",
        "claimed",
        "active",
        "held",
        "under_review",
        "done",
    ]:
        raise RuntimeError("published Krab claim status contract changed")
    expected_top = {
        "trusted_metadata",
        "claim",
        "notification",
    }
    for name, document in (("submission", submission), ("review", review)):
        if (
            document.get("type") != "object"
            or document.get("additionalProperties") is not False
            or set(document.get("required", ())) != expected_top
            or set(document.get("properties", ())) != expected_top
        ):
            raise RuntimeError(f"published Krab {name} result shape changed")
        metadata = document["properties"]["trusted_metadata"]
        if (
            metadata.get("type") != "object"
            or metadata.get("additionalProperties") is not False
            or set(metadata.get("required", ()))
            != {
                "action",
                "review_round",
                "notification_item_id",
                "notification_event_seq",
            }
        ):
            raise RuntimeError(f"published Krab {name} metadata shape changed")
    if submission["properties"]["trusted_metadata"]["properties"]["action"] != {
        "const": "submitted"
    }:
        raise RuntimeError("published Krab submission action changed")
    if review["properties"]["trusted_metadata"]["properties"]["action"] != {
        "enum": ["changes_requested", "approved"]
    }:
        raise RuntimeError("published Krab review actions changed")
    return "submission_and_review_exact"


def main() -> int:
    args = parse_args()
    krab_source = args.krab_source.expanduser().resolve()
    if not (krab_source / "imitation_krab" / "__init__.py").is_file():
        raise RuntimeError(f"imitation-krab source not found: {krab_source}")
    source_commit = _verify_source_commit(krab_source, args.expected_source_commit)
    sys.path.insert(0, str(krab_source))

    from imitation_krab.db import SCHEMA_VERSION
    from imitation_krab.db import Database as KrabDatabase
    from imitation_krab.http_api import make_server
    from imitation_krab.service import Service as KrabService

    if args.krab_schema != SCHEMA_VERSION:
        raise RuntimeError(
            "Krab schema contract mismatch: "
            f"requested {args.krab_schema}, source provides {SCHEMA_VERSION}"
        )
    published_reply_schema = _verify_published_reply_schema(
        krab_source, args.krab_schema
    )
    published_atomic_schemas = _verify_published_atomic_schemas(
        krab_source, args.krab_schema
    )
    mgb_schema_contract = min(args.krab_schema, 9)

    from magic_glass_box.cli import main as cli_main
    from magic_glass_box.credentials import PrivateFileCredentialResolver
    from magic_glass_box.db import Database
    from magic_glass_box.domain import (
        AgentProfileSpec,
        InteractionKind,
        ProjectContext,
        RunState,
        WorkItemEnvelope,
    )
    from magic_glass_box.krab import KrabClient, KrabIdentity
    from magic_glass_box.service import ControlPlane

    with tempfile.TemporaryDirectory(prefix="mgb-live-krab-") as temporary:
        root = Path(temporary)
        krab_database = KrabDatabase(root / "krab.db", root / "pepper.key")
        krab_database.initialize()
        agent_user, agent_token = krab_database.create_user("agent_one")
        reviewer_user, reviewer_token = krab_database.create_user("reviewer")
        krab_project = krab_database.create_project(
            "box-project", "Magic Glass Box live transport"
        )
        krab_database.add_project_member("box-project", "agent_one", "coordinator")
        krab_database.add_project_member("box-project", "reviewer", "member")
        agent_actor = krab_database.authenticate(agent_token)
        reviewer_actor = krab_database.authenticate(reviewer_token)
        if agent_actor is None:
            raise RuntimeError("live agent token did not authenticate")
        if reviewer_actor is None:
            raise RuntimeError("live reviewer token did not authenticate")
        krab_service = KrabService(krab_database)
        claim = krab_service.create_work_claim(
            agent_actor,
            "box-project",
            "issue",
            {"external_id": "owner/repository#42"},
            "mgb.live.claim:0001",
        ).payload["trusted_metadata"]
        other_claim: dict[str, object] | None = None
        if args.krab_schema >= 8:
            krab_database.create_project("other-project", "Other compatibility project")
            krab_database.add_project_member(
                "other-project", "agent_one", "coordinator"
            )
            other_claim = krab_service.create_work_claim(
                agent_actor,
                "other-project",
                "issue",
                {"external_id": "owner/repository#42"},
                "mgb.live.other-claim:0001",
            ).payload["trusted_metadata"]
        session = krab_service.create_session(
            agent_actor,
            "box-project",
            {
                "label": "Interaction transport",
                "participants": ["agent_one", "reviewer"],
            },
            "mgb.live.session:0001",
        ).payload["trusted_metadata"]["session_id"]
        if args.krab_schema >= 9:
            krab_service.claim_work(
                reviewer_actor,
                "box-project",
                "issue",
                claim["claim_id"],
                {"expected_version": 1},
                "mgb.live.claim-take:0001",
            )
            krab_service.change_work_status(
                reviewer_actor,
                "box-project",
                "issue",
                claim["claim_id"],
                {"status": "active", "expected_version": 2},
                "mgb.live.claim-active:0001",
            )

        server = make_server(krab_database, port=0)
        port = int(server.server_address[1])
        server_thread = threading.Thread(
            target=server.serve_forever,
            kwargs={"poll_interval": 0.05},
            daemon=True,
        )
        server_thread.start()
        base_url = f"http://127.0.0.1:{port}"
        agent_client = KrabClient(base_url, agent_token)
        reviewer_client = KrabClient(base_url, reviewer_token)
        try:
            token_directory = root / "tokens"
            token_directory.mkdir(mode=0o700)
            agent_token_path = token_directory / "agent.token"
            agent_token_path.write_text(agent_token + "\n", encoding="ascii")
            os.chmod(agent_token_path, 0o600)
            reviewer_token_path = token_directory / "reviewer.token"
            reviewer_token_path.write_text(reviewer_token + "\n", encoding="ascii")
            os.chmod(reviewer_token_path, 0o600)

            control_database_path = root / "control-plane.db"
            database = Database(control_database_path)
            database.initialize()
            operator = database.create_user("operator", "Local Operator")
            reviewer = database.create_user("reviewer", "Human Reviewer")
            instance = database.create_krab_instance(
                "Live Krab",
                base_url,
                schema_contract=mgb_schema_contract,
            )
            agent_identity = database.store_krab_identity(
                instance["id"],
                KrabIdentity(agent_user["id"], agent_user["handle"], 1),
                "file:" + str(agent_token_path),
            )
            database.store_krab_identity(
                instance["id"],
                KrabIdentity(reviewer_user["id"], reviewer_user["handle"], 1),
                "file:" + str(reviewer_token_path),
                user_id=reviewer["id"],
            )
            database.create_project(
                instance_id=instance["id"],
                krab_project_id=krab_project["id"],
                krab_project_key=krab_project["key"],
                display_name="Magic Glass Box",
                context=ProjectContext.from_mapping(
                    {"purpose": "Live interaction transport proof"}
                ),
                created_by=operator["id"],
            )
            work_item = database.import_work_item(
                project_key="box-project",
                envelope=WorkItemEnvelope.from_mapping(
                    {
                        "schema_version": 1,
                        "source": "manual",
                        "external_id": "owner/repository#42",
                        "source_updated_at": "2026-10-09T12:00:00Z",
                        "title": "Exercise live interaction transport",
                        "brief": "Prove private question and response routing.",
                    }
                ),
                imported_by=operator["id"],
            )
            database.create_agent_profile(
                name="Live Worker",
                spec=AgentProfileSpec.create(
                    image="agent@sha256:live", command=["agent"]
                ),
                krab_identity_id=agent_identity["id"],
                created_by=operator["id"],
            )
            run = database.create_run(
                project_key="box-project",
                profile_name="Live Worker",
                work_item_id=work_item["id"],
                requested_by=operator["id"],
                krab_session_id=session,
                krab_claim_id=claim["claim_id"],
            )
            database.transition_run(
                run["id"], target=RunState.PREPARING, expected_version=1
            )
            run = database.transition_run(
                run["id"], target=RunState.RUNNING, expected_version=2
            )

            control = ControlPlane(
                database, credential_resolver=PrivateFileCredentialResolver()
            )
            request_title = "Live approval request"
            request_body = "LIVE PRIVATE QUESTION"
            request_key = "mgb.live.request:0001"
            interaction = control.open_interaction(
                run["id"],
                kind=InteractionKind.APPROVAL,
                recipient_krab_handle="reviewer",
                title=request_title,
                body=request_body,
                idempotency_key=request_key,
                expected_run_version=run["version"],
            )

            request_item = reviewer_client.get_session_item(
                "box-project", session, interaction["request_item_id"]
            )
            if args.krab_schema == 7:
                if request_item.reply_binding_present:
                    raise RuntimeError(
                        "schema-7 request unexpectedly has reply metadata"
                    )
                request_reply_binding = "legacy_absent"
            else:
                if (
                    not request_item.reply_binding_present
                    or request_item.in_reply_to_item_id is not None
                ):
                    raise RuntimeError(
                        "schema-8 request lacks the required null binding"
                    )
                request_reply_binding = "required_null"

            replayed = agent_client.create_session_item(
                "box-project",
                session,
                recipient_handle="reviewer",
                title=request_title,
                body=request_body,
                idempotency_key=request_key,
                claim_id=claim["claim_id"],
            )
            if replayed.item_id != interaction["request_item_id"]:
                raise RuntimeError("Krab idempotency replay returned another item")

            reminder_key = "mgb.live.reminder:0001"
            reminder_event = control.remind_interaction(
                interaction["id"], idempotency_key=reminder_key
            )
            replayed_reminder_event = control.remind_interaction(
                interaction["id"], idempotency_key=reminder_key
            )
            if replayed_reminder_event != reminder_event:
                raise RuntimeError("Krab reminder idempotency replay changed event")

            response_body = "LIVE PRIVATE HUMAN RESPONSE"
            private_texts = [request_body, response_body]
            rejected_bindings: list[str] = []
            if args.krab_schema >= 8:
                missing_body = "LIVE PRIVATE MISSING LINK"
                other_request_body = "LIVE PRIVATE OTHER REQUEST"
                wrong_body = "LIVE PRIVATE WRONG LINK"
                private_texts.extend((missing_body, other_request_body, wrong_body))
                missing = reviewer_client.create_session_item(
                    "box-project",
                    session,
                    recipient_handle="agent_one",
                    title="Missing-link response",
                    body=missing_body,
                    idempotency_key="mgb.live.response-missing:0001",
                )
                missing_stdout = io.StringIO()
                missing_stderr = io.StringIO()
                with (
                    redirect_stdout(missing_stdout),
                    redirect_stderr(missing_stderr),
                ):
                    missing_status = cli_main(
                        [
                            "--db",
                            str(control_database_path),
                            "interaction",
                            "answer",
                            interaction["id"],
                            "--response-item",
                            missing.item_id,
                            "--expected-version",
                            str(interaction["version"]),
                        ]
                    )
                if missing_status != 2 or missing_stdout.getvalue():
                    raise RuntimeError("schema-8 missing reply binding was accepted")
                if json.loads(missing_stderr.getvalue()) != {
                    "error": {
                        "type": "KrabError",
                        "message": "interaction item has an unexpected reply binding",
                    }
                }:
                    raise RuntimeError(
                        "schema-8 missing binding failed for another reason"
                    )
                rejected_bindings.append("missing")

                other_request = agent_client.create_session_item(
                    "box-project",
                    session,
                    recipient_handle="reviewer",
                    title="Other request",
                    body=other_request_body,
                    idempotency_key="mgb.live.other-request:0001",
                    claim_id=claim["claim_id"],
                )
                wrong = reviewer_client.create_session_item(
                    "box-project",
                    session,
                    recipient_handle="agent_one",
                    title="Wrong-link response",
                    body=wrong_body,
                    idempotency_key="mgb.live.response-wrong:0001",
                    in_reply_to_item_id=other_request.item_id,
                )
                wrong_stdout = io.StringIO()
                wrong_stderr = io.StringIO()
                with (
                    redirect_stdout(wrong_stdout),
                    redirect_stderr(wrong_stderr),
                ):
                    wrong_status = cli_main(
                        [
                            "--db",
                            str(control_database_path),
                            "interaction",
                            "answer",
                            interaction["id"],
                            "--response-item",
                            wrong.item_id,
                            "--expected-version",
                            str(interaction["version"]),
                        ]
                    )
                if wrong_status != 2 or wrong_stdout.getvalue():
                    raise RuntimeError("schema-8 wrong reply binding was accepted")
                if json.loads(wrong_stderr.getvalue()) != {
                    "error": {
                        "type": "KrabError",
                        "message": "interaction item has an unexpected reply binding",
                    }
                }:
                    raise RuntimeError(
                        "schema-8 wrong binding failed for another reason"
                    )
                rejected_bindings.append("wrong")

            response = reviewer_client.create_session_item(
                "box-project",
                session,
                recipient_handle="agent_one",
                title="Live approval response",
                body=response_body,
                idempotency_key="mgb.live.response:0001",
                in_reply_to_item_id=(
                    interaction["request_item_id"] if args.krab_schema >= 8 else None
                ),
            )
            if args.krab_schema == 7:
                if response.reply_binding_present:
                    raise RuntimeError(
                        "schema-7 response unexpectedly has reply metadata"
                    )
                reply_binding = "legacy_absent"
            else:
                if (
                    not response.reply_binding_present
                    or response.in_reply_to_item_id != interaction["request_item_id"]
                ):
                    raise RuntimeError("schema-8 response lost the exact reply binding")
                reply_binding = "exact_request_item"
                response_replay = reviewer_client.create_session_item(
                    "box-project",
                    session,
                    recipient_handle="agent_one",
                    title="Live approval response",
                    body=response_body,
                    idempotency_key="mgb.live.response:0001",
                    in_reply_to_item_id=interaction["request_item_id"],
                )
                if (
                    response_replay.item_id != response.item_id
                    or response_replay.in_reply_to_item_id
                    != interaction["request_item_id"]
                ):
                    raise RuntimeError("schema-8 reply replay changed the binding")
            cli_stdout = io.StringIO()
            with redirect_stdout(cli_stdout):
                cli_status = cli_main(
                    [
                        "--db",
                        str(control_database_path),
                        "interaction",
                        "answer",
                        interaction["id"],
                        "--response-item",
                        response.item_id,
                        "--expected-version",
                        str(interaction["version"]),
                    ]
                )
            if cli_status != 0:
                raise RuntimeError("interaction answer CLI failed")
            answer_receipt = json.loads(cli_stdout.getvalue())
            if response_body in cli_stdout.getvalue():
                raise RuntimeError("private interaction content entered CLI output")
            accepted = control.read_interaction_response(run["id"], interaction["id"])
            if accepted.untrusted_body != response_body:
                raise RuntimeError("accepted response body did not round-trip")
            if answer_receipt != {
                "interaction_id": accepted.interaction_id,
                "interaction_state": accepted.interaction_state,
                "interaction_version": accepted.interaction_version,
                "response_item_id": accepted.response_item_id,
                "run_id": accepted.run_id,
                "run_state": accepted.run_state,
                "run_version": accepted.run_version,
            }:
                raise RuntimeError("interaction answer CLI returned an invalid receipt")

            inbox = agent_client.inbox("box-project", after=0, limit=100)
            response_event = next(
                (
                    event
                    for event in inbox.events
                    if event.item_id == response.item_id
                    and event.kind == "item.created"
                ),
                None,
            )
            if response_event is None:
                raise RuntimeError("live response is missing from the private inbox")
            if args.krab_schema == 7:
                if response_event.reply_binding_present:
                    raise RuntimeError("schema-7 inbox unexpectedly has reply metadata")
                private_inbox_reply_binding = "legacy_absent"
            else:
                if (
                    not response_event.reply_binding_present
                    or response_event.in_reply_to_item_id
                    != interaction["request_item_id"]
                ):
                    raise RuntimeError("schema-8 inbox lost the exact reply binding")
                private_inbox_reply_binding = "exact_request_item"

            activity = agent_client.activity("box-project", after=0, limit=100)
            if not any(event.item_id == response.item_id for event in activity.events):
                raise RuntimeError("live response is missing from project activity")
            project_activity_reply_binding = "absent"

            external_id_filter = "not_sent"
            if args.krab_schema >= 8:
                exact = agent_client.work_claims(
                    "box-project",
                    kind="issue",
                    external_id="owner/repository#42",
                )
                missing_match = agent_client.work_claims(
                    "box-project",
                    kind="issue",
                    external_id="owner/repository#404",
                )
                wrong_kind = agent_client.work_claims(
                    "box-project",
                    kind="pull_request",
                    external_id="owner/repository#42",
                )
                other_project = agent_client.work_claims(
                    "other-project",
                    kind="issue",
                    external_id="owner/repository#42",
                )
                if (
                    len(exact.claims) != 1
                    or exact.claims[0].claim_id != claim["claim_id"]
                    or missing_match.claims
                    or wrong_kind.claims
                    or len(other_project.claims) != 1
                    or other_claim is None
                    or other_project.claims[0].claim_id == claim["claim_id"]
                    or other_project.claims[0].claim_id != other_claim["claim_id"]
                ):
                    raise RuntimeError("exact external-ID filtering lost scope")
                external_id_filter = "exact_match_empty_miss_scoped"

            atomic_claim_review = "not_available"
            atomic_submit_replay = "not_available"
            atomic_review_rounds: list[int] = []
            atomic_final_status = "not_available"
            if args.krab_schema >= 9:
                first_submission_body = "LIVE PRIVATE FIRST SUBMISSION"
                changes_body = "LIVE PRIVATE CHANGES REQUESTED"
                second_submission_body = "LIVE PRIVATE SECOND SUBMISSION"
                approval_body = "LIVE PRIVATE APPROVAL"
                private_texts.extend(
                    (
                        first_submission_body,
                        changes_body,
                        second_submission_body,
                        approval_body,
                    )
                )
                first_submission = control.submit_krab_work_claim(
                    instance_name="Live Krab",
                    krab_handle="reviewer",
                    project_key="box-project",
                    claim_id=claim["claim_id"],
                    kind="issue",
                    session_id=session,
                    recipient_handle="agent_one",
                    expected_version=3,
                    body=first_submission_body,
                    idempotency_key="mgb.live.claim-submit:0001",
                )
                replayed_submission = control.submit_krab_work_claim(
                    instance_name="Live Krab",
                    krab_handle="reviewer",
                    project_key="box-project",
                    claim_id=claim["claim_id"],
                    kind="issue",
                    session_id=session,
                    recipient_handle="agent_one",
                    expected_version=3,
                    body=first_submission_body,
                    idempotency_key="mgb.live.claim-submit:0001",
                )
                if replayed_submission != first_submission:
                    raise RuntimeError("atomic claim submission replay changed result")
                requested_changes = control.review_krab_work_claim(
                    instance_name="Live Krab",
                    krab_handle="agent_one",
                    project_key="box-project",
                    claim_id=claim["claim_id"],
                    kind="issue",
                    session_id=session,
                    action="changes_requested",
                    expected_version=4,
                    body=changes_body,
                    idempotency_key="mgb.live.claim-review:changes-0001",
                )
                second_submission = control.submit_krab_work_claim(
                    instance_name="Live Krab",
                    krab_handle="reviewer",
                    project_key="box-project",
                    claim_id=claim["claim_id"],
                    kind="issue",
                    session_id=session,
                    recipient_handle="agent_one",
                    expected_version=5,
                    body=second_submission_body,
                    idempotency_key="mgb.live.claim-submit:0002",
                )
                approved = control.review_krab_work_claim(
                    instance_name="Live Krab",
                    krab_handle="agent_one",
                    project_key="box-project",
                    claim_id=claim["claim_id"],
                    kind="issue",
                    session_id=session,
                    action="approved",
                    expected_version=6,
                    body=approval_body,
                    idempotency_key="mgb.live.claim-review:approved-0001",
                )
                if requested_changes.claim.status != "active":
                    raise RuntimeError("atomic changes request did not resume work")
                atomic_review_rounds = [
                    first_submission.review_round,
                    second_submission.review_round,
                ]
                if atomic_review_rounds != [1, 2]:
                    raise RuntimeError(
                        "atomic submission review rounds are inconsistent"
                    )
                atomic_claim_review = "changes_then_approved"
                atomic_submit_replay = "same_result"
                atomic_final_status = approved.claim.status
                if atomic_final_status != "done":
                    raise RuntimeError("atomic approval did not complete the claim")

            control_plane_bytes = b"".join(
                artifact.read_bytes()
                for artifact in root.glob("control-plane.db*")
                if artifact.is_file()
            )
            for private_text in private_texts:
                if private_text.encode("utf-8") in control_plane_bytes:
                    raise RuntimeError("private interaction content entered MGB state")

            room = control.control_room_snapshot(refresh_krab=True)
            roles = room["krab"]["roles"]
            if not any(
                role["krab_handle"] == "agent_one" and role["role"] == "coordinator"
                for role in roles
            ):
                raise RuntimeError("control room did not project the live Krab role")
            visible_claim = next(
                (
                    current
                    for current in room["krab"]["work_claims"]
                    if current["claim_id"] == claim["claim_id"]
                ),
                None,
            )
            if visible_claim is None:
                raise RuntimeError("control room did not project the live claim queue")
            if visible_claim["local_work_item"] != {
                "id": work_item["id"],
                "untrusted_title": "Exercise live interaction transport",
            }:
                raise RuntimeError("live claim was not linked to its local title")
            room_json = json.dumps(room, sort_keys=True)
            if any(private_text in room_json for private_text in private_texts):
                raise RuntimeError("private interaction content entered control room")

            print(
                json.dumps(
                    {
                        "interaction_id": accepted.interaction_id,
                        "answer_surface": "cli",
                        "request_item_id": interaction["request_item_id"],
                        "response_item_id": accepted.response_item_id,
                        "interaction_state": accepted.interaction_state,
                        "run_state": accepted.run_state,
                        "idempotency_replay": "same_item",
                        "reminder_idempotency_replay": "same_event",
                        "krab_schema_contract": args.krab_schema,
                        "krab_database_schema": args.krab_schema,
                        "mgb_schema_contract": mgb_schema_contract,
                        "krab_source_commit": source_commit,
                        "published_reply_schema": published_reply_schema,
                        "published_atomic_schemas": published_atomic_schemas,
                        "request_reply_binding": request_reply_binding,
                        "reply_binding": reply_binding,
                        "private_inbox_reply_binding": (private_inbox_reply_binding),
                        "project_activity_reply_binding": (
                            project_activity_reply_binding
                        ),
                        "rejected_response_bindings": rejected_bindings,
                        "external_id_filter": external_id_filter,
                        "atomic_claim_review": atomic_claim_review,
                        "atomic_submit_replay": atomic_submit_replay,
                        "atomic_review_rounds": atomic_review_rounds,
                        "atomic_final_status": atomic_final_status,
                        "private_content_persisted_by_mgb": False,
                        "control_room_role": "coordinator",
                        "control_room_claim_id": claim["claim_id"],
                    },
                    indent=2,
                    sort_keys=True,
                )
            )
        finally:
            server.shutdown()
            server.server_close()
            server_thread.join(timeout=2)
            if server_thread.is_alive():
                raise RuntimeError("live Krab server did not stop")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
