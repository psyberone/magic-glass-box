#!/usr/bin/env python3
from __future__ import annotations

import argparse
import hashlib
import importlib.util
import json
import os
import re
import subprocess
import sys
from collections.abc import Mapping, Sequence
from datetime import UTC, datetime, timedelta
from pathlib import Path
from types import ModuleType

from magic_glass_box.domain import canonical_json
from magic_glass_box.remote_appliance import ssh_forced_command

SCRIPT_DIRECTORY = Path(__file__).resolve().parent
REPOSITORY_EXTERNAL_ID = "magic-glass-box/magic-glass-box"
CONFIRMATION = "I_UNDERSTAND_THIS_RUNS_REMOTE_APPLIANCE_JOBS"
MATRIX_RECIPES = frozenset(
    {
        "cancel-proof",
        "isolation-check",
        "isolation-seed",
        "m15-proof",
        "timeout-proof",
    }
)
FORBIDDEN_JOB_ENVIRONMENT = frozenset(
    {
        "ANTHROPIC_API_KEY",
        "AZURE_CLIENT_SECRET",
        "AZURE_STORAGE_KEY",
        "DOCKER_AUTH_CONFIG",
        "DOCKER_CONFIG",
        "DOCKER_HOST",
        "GH_TOKEN",
        "GITHUB_TOKEN",
        "GOOGLE_API_KEY",
        "OPENAI_API_KEY",
        "SSH_AGENT_PID",
        "SSH_AUTH_SOCK",
    }
)
EXECUTION_ID_RE = re.compile(r"^rex_[0-9a-f]{32}$")
FAILURE_ENTRY_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$")
FAILURE_DOCUMENTS = frozenset({"runtime.json", "source.json", "status.json"})


def _load_sibling(name: str) -> ModuleType:
    path = SCRIPT_DIRECTORY / f"{name}.py"
    spec = importlib.util.spec_from_file_location(f"m19b4_{name}", path)
    if spec is None or spec.loader is None:
        raise RuntimeError("M19B proof dependency could not be loaded")
    module = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = module
    spec.loader.exec_module(module)
    return module


boundary = _load_sibling("check_live_remote_appliance_ssh")
execution = _load_sibling("check_live_remote_execution")


class ProofError(boundary.ProofError):
    pass


def matrix_appliance_config(
    *,
    controller_image_id: str,
    engine_mode: str = "host_authority",
    proof_image_id: str,
    state_identity: str,
    state_directory: str,
    isolation_token: str,
) -> bytes:
    if (
        boundary.IMAGE_ID_RE.fullmatch(proof_image_id) is None
        or boundary.SHA256_RE.fullmatch(isolation_token) is None
    ):
        raise ProofError("matrix recipe authority is invalid")
    base = json.loads(
        boundary.appliance_config(
            controller_image_id=controller_image_id,
            state_identity=state_identity,
            socket_group=0,
            state_directory=state_directory,
            engine_mode=engine_mode,
        )
    )
    common = {
        "cpu_millis": 2000,
        "image_id": proof_image_id,
        "max_artifact_bytes": 1048576,
        "max_artifacts": 1000,
        "memory_bytes": 2147483648,
        "pids_limit": 256,
        "stop_seconds": 10,
    }
    base["repositories"] = [REPOSITORY_EXTERNAL_ID]
    base["recipes"] = {
        "cancel-proof": {
            **common,
            "command": ["cancel"],
            "timeout_seconds": 600,
        },
        "isolation-check": {
            **common,
            "command": ["isolation-check", isolation_token],
            "timeout_seconds": 120,
        },
        "isolation-seed": {
            **common,
            "command": ["isolation-seed", isolation_token],
            "timeout_seconds": 120,
        },
        "m15-proof": {
            **common,
            "command": ["prove"],
            "timeout_seconds": 900,
        },
        "timeout-proof": {
            **common,
            "command": ["cancel"],
            "timeout_seconds": 10,
        },
    }
    return (canonical_json(base) + "\n").encode("utf-8")


def matrix_recipe_authorities(
    runner_identity: object, *, expected_image_id: str
) -> dict[str, str]:
    if (
        not isinstance(runner_identity, Mapping)
        or runner_identity.get("schema_version") != 2
        or runner_identity.get("repositories") != [REPOSITORY_EXTERNAL_ID]
        or not isinstance(runner_identity.get("deployment"), Mapping)
        or boundary.IMAGE_ID_RE.fullmatch(expected_image_id) is None
    ):
        raise ProofError("matrix runner identity is invalid")
    recipes = runner_identity.get("recipes")
    if not isinstance(recipes, list) or len(recipes) != len(MATRIX_RECIPES):
        raise ProofError("matrix runner identity is invalid")
    result: dict[str, str] = {}
    for value in recipes:
        if not isinstance(value, Mapping) or set(value) != {
            "image_id",
            "recipe_id",
            "recipe_sha256",
        }:
            raise ProofError("matrix runner identity is invalid")
        name = value["recipe_id"]
        digest = value["recipe_sha256"]
        if (
            not isinstance(name, str)
            or name not in MATRIX_RECIPES
            or name in result
            or value["image_id"] != expected_image_id
            or not isinstance(digest, str)
            or boundary.SHA256_RE.fullmatch(digest) is None
        ):
            raise ProofError("matrix runner identity is invalid")
        result[name] = digest
    if set(result) != MATRIX_RECIPES:
        raise ProofError("matrix runner identity is invalid")
    return result


def inspect_job_container(
    value: object,
    *,
    execution_id: str,
    state_directory: str,
    proof_image_id: str,
) -> dict[str, object]:
    if (
        not isinstance(value, Mapping)
        or EXECUTION_ID_RE.fullmatch(execution_id) is None
        or not state_directory.startswith("/")
        or boundary.IMAGE_ID_RE.fullmatch(proof_image_id) is None
    ):
        raise ProofError("remote job inspection is invalid")
    container_id = value.get("Id")
    config = value.get("Config")
    host = value.get("HostConfig")
    mounts = value.get("Mounts")
    expected_name = "/mgb-" + execution_id.removeprefix("rex_")
    if (
        not isinstance(container_id, str)
        or boundary.CONTAINER_ID_RE.fullmatch(container_id) is None
        or value.get("Name") != expected_name
        or value.get("Image") != proof_image_id
        or not isinstance(config, Mapping)
        or config.get("User") != "65532:65532"
        or not isinstance(host, Mapping)
        or host.get("ReadonlyRootfs") is not True
        or host.get("NetworkMode") != "none"
        or host.get("Privileged") is not False
        or host.get("CapAdd") not in (None, [])
        or host.get("CapDrop") != ["ALL"]
        or not isinstance(host.get("SecurityOpt"), list)
        or "no-new-privileges" not in host["SecurityOpt"]
        or not isinstance(mounts, list)
        or len(mounts) != 2
    ):
        raise ProofError("remote job inspection is invalid")
    environment = config.get("Env")
    if not isinstance(environment, list) or any(
        not isinstance(item, str) or "=" not in item for item in environment
    ):
        raise ProofError("remote job inspection is invalid")
    names = {item.split("=", 1)[0] for item in environment}
    if (
        names.intersection(FORBIDDEN_JOB_ENVIRONMENT)
        or "MGB_ARTIFACT_PATH=/mgb-artifacts.tar.gz" not in environment
    ):
        raise ProofError("remote job credential containment failed")
    by_destination: dict[str, Mapping[str, object]] = {}
    for mount in mounts:
        if not isinstance(mount, Mapping):
            raise ProofError("remote job mount policy is invalid")
        destination = mount.get("Destination")
        if not isinstance(destination, str) or destination in by_destination:
            raise ProofError("remote job mount policy is invalid")
        by_destination[destination] = mount
    job_root = f"{state_directory}/jobs/{execution_id}"
    expected = {
        "/workspace": (f"{job_root}/workspace", False),
        "/mgb-artifacts.tar.gz": (f"{job_root}/artifact-upload.tar.gz", True),
    }
    if set(by_destination) != set(expected):
        raise ProofError("remote job mount policy is invalid")
    sources: list[str] = []
    for destination, (source, writable) in expected.items():
        mount = by_destination[destination]
        if (
            mount.get("Type") != "bind"
            or mount.get("Source") != source
            or mount.get("RW") is not writable
        ):
            raise ProofError("remote job mount policy is invalid")
        sources.append(source)
    if len(set(sources)) != 2:
        raise ProofError("remote job mount policy is invalid")
    return {
        "container_id": container_id,
        "execution_id": execution_id,
        "source_sha256": [
            hashlib.sha256(source.encode("utf-8")).hexdigest() for source in sources
        ],
    }


def matrix_execution_ids(report: object) -> tuple[str, ...]:
    if not isinstance(report, Mapping):
        raise ProofError("matrix report is invalid")
    try:
        matrix = report["appliance_matrix"]
        isolation = matrix["isolation"]
        values = (
            report["quality"]["execution_id"],
            report["cancellation"]["execution_id"],
            matrix["timeout"]["execution_id"],
            isolation["seeded"]["execution_id"],
            isolation["isolated"]["execution_id"],
        )
    except (KeyError, TypeError) as exc:
        raise ProofError("matrix report is invalid") from exc
    if any(
        not isinstance(value, str) or EXECUTION_ID_RE.fullmatch(value) is None
        for value in values
    ) or len(set(values)) != len(values):
        raise ProofError("matrix report is invalid")
    return values


def _ensure_remote_image(
    *,
    docker_binary: Path,
    admin: object,
    image: str,
    proof_root: Path,
) -> str:
    local_id = boundary._one_line(
        boundary._run(
            boundary.BoundedCommandRunner(),
            [str(docker_binary), "image", "inspect", image, "--format={{.Id}}"],
            home=proof_root,
        ),
        subject="local proof image identity",
    )
    if boundary.IMAGE_ID_RE.fullmatch(local_id) is None:
        raise ProofError("local proof image identity is invalid")
    observed = admin.run(
        [boundary.REMOTE_DOCKER, "image", "inspect", image, "--format={{.Id}}"],
        allow_failure=True,
    )
    if observed.returncode == 0:
        if (
            boundary._one_line(observed, subject="remote proof image identity")
            != local_id
        ):
            raise ProofError("remote proof image tag is already different")
    else:
        transfer = proof_root / (
            "transfer-" + hashlib.sha256(image.encode()).hexdigest()[:16]
        )
        transfer.mkdir(mode=0o700)
        boundary._stream_image(
            docker_binary=docker_binary,
            admin=admin,
            image=image,
            proof_root=transfer,
        )
    remote_id = boundary._one_line(
        admin.run(
            [boundary.REMOTE_DOCKER, "image", "inspect", image, "--format={{.Id}}"]
        ),
        subject="remote proof image identity",
    )
    if remote_id != local_id:
        raise ProofError("remote proof image identity does not match")
    return local_id


def _controller_json(admin: object, controller_id: str, *arguments: str) -> object:
    return boundary._strict_json(
        admin.run(
            [
                boundary.REMOTE_DOCKER,
                "exec",
                "-i",
                controller_id,
                *arguments,
            ]
        ).stdout,
        subject="controller inspection",
    )


def _state_execution_ids(
    admin: object, *, image: str, state_directory: str
) -> tuple[str, ...]:
    program = (
        "import json,os; root='/state/jobs'; "
        "print(json.dumps(sorted(os.listdir(root)) if os.path.isdir(root) else []))"
    )
    result = admin.run(
        [
            boundary.REMOTE_DOCKER,
            "run",
            "--rm",
            "--user",
            "0:0",
            "--network",
            "none",
            "--entrypoint",
            "/usr/local/bin/python",
            "--mount",
            f"type=bind,src={state_directory},dst=/state,readonly",
            image,
            "-c",
            program,
        ],
        timeout=120,
    )
    value = boundary._strict_json(result.stdout, subject="proof job inventory")
    if not isinstance(value, list) or any(
        not isinstance(item, str) or EXECUTION_ID_RE.fullmatch(item) is None
        for item in value
    ):
        raise ProofError("proof job inventory is invalid")
    return tuple(value)


def validate_failure_inventory(value: object) -> list[dict[str, object]]:
    if not isinstance(value, list) or len(value) > 16:
        raise ProofError("proof failure inventory is invalid")
    result: list[dict[str, object]] = []
    for raw in value:
        if not isinstance(raw, Mapping) or set(raw) != {
            "baseline_present",
            "documents",
            "entries",
            "execution_id",
            "workspace_entry_count",
        }:
            raise ProofError("proof failure inventory is invalid")
        baseline_present = raw["baseline_present"]
        execution_id = raw["execution_id"]
        entries = raw["entries"]
        documents = raw["documents"]
        workspace_entry_count = raw["workspace_entry_count"]
        if (
            not isinstance(baseline_present, bool)
            or not isinstance(execution_id, str)
            or EXECUTION_ID_RE.fullmatch(execution_id) is None
            or isinstance(workspace_entry_count, bool)
            or not isinstance(workspace_entry_count, int)
            or not 0 <= workspace_entry_count <= 100_000
            or not isinstance(entries, list)
            or len(entries) > 32
            or entries != sorted(set(entries))
            or any(
                not isinstance(entry, str) or FAILURE_ENTRY_RE.fullmatch(entry) is None
                for entry in entries
            )
            or not isinstance(documents, Mapping)
            or not set(documents).issubset(FAILURE_DOCUMENTS)
            or any(not isinstance(document, Mapping) for document in documents.values())
            or any(name not in entries for name in documents)
        ):
            raise ProofError("proof failure inventory is invalid")
        result.append(
            {
                "baseline_present": baseline_present,
                "documents": {
                    name: dict(document) for name, document in documents.items()
                },
                "entries": list(entries),
                "execution_id": execution_id,
                "workspace_entry_count": workspace_entry_count,
            }
        )
    if [item["execution_id"] for item in result] != sorted(
        item["execution_id"] for item in result
    ):
        raise ProofError("proof failure inventory is invalid")
    return result


def _state_failure_inventory(
    admin: object, *, image: str, state_directory: str
) -> list[dict[str, object]]:
    program = """import json, os, re
root = "/state/jobs"
allowed = ("runtime.json", "source.json", "status.json")
items = []
for execution_id in sorted(os.listdir(root)) if os.path.isdir(root) else ():
    if re.fullmatch(r"rex_[0-9a-f]{32}", execution_id) is None:
        continue
    directory = os.path.join(root, execution_id)
    entries = sorted(os.listdir(directory))
    baseline = os.path.join(
        "/state/evidence/.staging", "att_" + execution_id.removeprefix("rex_") + ".json"
    )
    workspace_entry_count = 0
    workspace = os.path.join(directory, "workspace")
    for _current, directories, files in os.walk(workspace):
        workspace_entry_count += len(directories) + len(files)
        if workspace_entry_count > 100000:
            break
    documents = {}
    for name in allowed:
        path = os.path.join(directory, name)
        try:
            with open(path, "rb") as stream:
                raw = stream.read(65537)
            value = json.loads(raw)
            if len(raw) <= 65536 and isinstance(value, dict):
                documents[name] = value
        except (OSError, ValueError):
            pass
    items.append(
        {
            "baseline_present": os.path.isfile(baseline),
            "documents": documents,
            "entries": entries,
            "execution_id": execution_id,
            "workspace_entry_count": workspace_entry_count,
        }
    )
print(json.dumps(items, sort_keys=True, separators=(",", ":")))
"""
    result = admin.run(
        [
            boundary.REMOTE_DOCKER,
            "run",
            "--rm",
            "--user",
            "0:0",
            "--network",
            "none",
            "--entrypoint",
            "/usr/local/bin/python",
            "--mount",
            f"type=bind,src={state_directory},dst=/state,readonly",
            image,
            "-c",
            program,
        ],
        timeout=120,
    )
    return validate_failure_inventory(
        boundary._strict_json(result.stdout, subject="proof failure inventory")
    )


def _write_report(root: Path, value: Mapping[str, object]) -> None:
    execution.write_private_json(root / "report.json", value)


def run_proof(args: argparse.Namespace) -> dict[str, object]:
    if args.confirmation != CONFIRMATION:
        raise ProofError("explicit appliance job confirmation is required")
    if (
        boundary.PROOF_ID_RE.fullmatch(args.proof_id) is None
        or boundary.SSH_ALIAS_RE.fullmatch(args.administrative_host) is None
        or boundary.IMAGE_REFERENCE_RE.fullmatch(args.controller_image) is None
        or boundary.IMAGE_REFERENCE_RE.fullmatch(args.proof_image) is None
        or args.engine_mode not in {"rootless", "host_authority"}
        or boundary.USER_RE.fullmatch(args.runner_account) is None
        or args.runner_account == "root"
    ):
        raise ProofError("live matrix arguments are invalid")
    repository = args.repository.expanduser().resolve(strict=True)
    proof_root = boundary._prepare_root(args.proof_root)
    names = boundary.remote_names(args.proof_id, checkpoint=4)
    runner = boundary.BoundedCommandRunner()
    ssh_binary = boundary._required_executable("ssh")
    git_binary = boundary._required_executable("git")
    docker_binary = boundary._required_executable("docker")
    keygen_binary = boundary._required_executable("ssh-keygen")
    local_home = Path.home()
    target = boundary.parse_ssh_configuration(
        boundary._run(
            runner,
            [str(ssh_binary), "-G", args.administrative_host],
            home=local_home,
        ).stdout
    )
    admin = boundary.RemoteAdmin(
        ssh_binary=ssh_binary,
        alias=args.administrative_host,
        runner=runner,
        home=local_home,
    )
    administrative_uid = boundary._one_line(
        admin.run(["/usr/bin/id", "-u"]), subject="remote administrative user"
    )
    if not administrative_uid.isdigit() or administrative_uid == "0":
        raise ProofError("remote administrative account must be non-root")
    socket_source = "/var/run/docker.sock"
    forced_target = target
    runner_account = target.user
    runner_uid = administrative_uid
    if args.engine_mode == "rootless":
        account = boundary.parse_runner_account(
            admin.run(["/usr/bin/getent", "passwd", args.runner_account]).stdout,
            expected_handle=args.runner_account,
        )
        boundary.assert_runner_groups(
            admin.run(["/usr/bin/id", "-G", account.handle]).stdout,
            account=account,
        )
        runner_admin = boundary.RemoteAdmin(
            ssh_binary=ssh_binary,
            alias=args.administrative_host,
            runner=runner,
            home=local_home,
            docker_context="rootless",
            remote_account=account,
        )
        observed_uid = boundary._one_line(
            runner_admin.run(["/usr/bin/id", "-u"]),
            subject="dedicated runner account",
        )
        if observed_uid != str(account.uid):
            raise ProofError("dedicated runner account is invalid")
        runner_sudo = runner_admin.run(
            ["/usr/bin/sudo", "-n", "/usr/bin/true"],
            allow_failure=True,
        )
        if runner_sudo.returncode == 0:
            raise ProofError("dedicated runner account has sudo authority")
        context = boundary._strict_json(
            runner_admin.run(
                [boundary.REMOTE_DOCKER, "context", "inspect", "rootless"]
            ).stdout,
            subject="rootless Docker context",
        )
        socket_source = boundary.rootless_socket_from_context(
            context, remote_uid=str(account.uid)
        )
        security_options = boundary._strict_json(
            runner_admin.run(
                [
                    boundary.REMOTE_DOCKER,
                    "info",
                    "--format={{json .SecurityOptions}}",
                ]
            ).stdout,
            subject="rootless Docker engine",
        )
        boundary.assert_rootless_security_options(security_options)
        admin = runner_admin
        forced_target = boundary.SSHTarget(
            hostname=target.hostname,
            user=account.handle,
            port=target.port,
        )
        runner_account = account.handle
        runner_uid = str(account.uid)
    else:
        admin = boundary.RemoteAdmin(
            ssh_binary=ssh_binary,
            alias=args.administrative_host,
            runner=runner,
            home=local_home,
            docker_context="default",
        )
    host_runner = admin.run(
        [
            "/bin/sh",
            "-c",
            f"command -v {boundary.RUNNER_ENTRYPOINT.rsplit('/', 1)[1]}",
        ],
        allow_failure=True,
    )
    if host_runner.returncode == 0:
        raise ProofError("host-installed MGB runner is still present")
    remote_home = boundary._one_line(
        admin.run(["/usr/bin/printenv", "HOME"]), subject="remote home directory"
    )
    if args.engine_mode == "rootless" and remote_home != account.home:
        raise ProofError("dedicated runner home is invalid")
    state_directory = boundary.remote_state_directory(remote_home, names)
    controller_image_id = _ensure_remote_image(
        docker_binary=docker_binary,
        admin=admin,
        image=args.controller_image,
        proof_root=proof_root,
    )
    proof_image_id = _ensure_remote_image(
        docker_binary=docker_binary,
        admin=admin,
        image=args.proof_image,
        proof_root=proof_root,
    )
    if args.engine_mode == "rootless":
        socket_group = boundary.rootless_socket_group(
            admin,
            image=args.controller_image,
            socket_source=socket_source,
        )
    else:
        socket_group_text = boundary._one_line(
            admin.run(["/usr/bin/stat", "--format=%g", socket_source]),
            subject="remote Docker socket group",
        )
        if not socket_group_text.isdigit():
            raise ProofError("remote Docker socket group is invalid")
        socket_group = int(socket_group_text)
    state_identity = os.urandom(32).hex()
    isolation_token = os.urandom(32).hex()
    config = matrix_appliance_config(
        controller_image_id=controller_image_id,
        engine_mode=args.engine_mode,
        proof_image_id=proof_image_id,
        state_identity=state_identity,
        state_directory=state_directory,
        isolation_token=isolation_token,
    )
    boundary._assert_remote_names_clear(admin, names, state_directory=state_directory)
    boundary._assert_key_slot_clear(admin, names)

    key_path = proof_root / "id_ed25519"
    public_path = proof_root / "id_ed25519.pub"
    known_hosts = proof_root / "known_hosts"
    connection_path = proof_root / "execution-connection.json"
    config_volume_claimed = False
    state_claimed = True
    controller_claimed = True
    key_cleanup_needed = False
    cleanup_errors: list[str] = []
    body_error: BaseException | None = None
    report: dict[str, object] | None = None
    controller_id: str | None = None
    try:
        config_volume_claimed = True
        admin.run([boundary.REMOTE_DOCKER, "volume", "create", names.config_volume])
        boundary._initialize_state_directory(
            admin, args.controller_image, state_directory
        )
        boundary._write_config_volume(
            admin, args.controller_image, names.config_volume, config
        )
        controller_id = boundary._one_line(
            admin.run(
                boundary._create_controller_arguments(
                    names=names,
                    image=args.controller_image,
                    socket_group=socket_group,
                    socket_source=socket_source,
                    state_directory=state_directory,
                )
            ),
            subject="controller creation",
        )
        if boundary.CONTAINER_ID_RE.fullmatch(controller_id) is None:
            raise ProofError("controller identity is invalid")
        admin.run([boundary.REMOTE_DOCKER, "start", controller_id])
        runner_document = _controller_json(
            admin,
            controller_id,
            boundary.RUNNER_ENTRYPOINT,
            "inspect",
            "--config",
            boundary.RUNNER_CONFIG,
        )
        if (
            not isinstance(runner_document, Mapping)
            or runner_document.get("status") != "configured"
            or not isinstance(runner_document.get("runner"), Mapping)
        ):
            raise ProofError("runner identity is invalid")
        runner_identity = runner_document["runner"]
        recipes = matrix_recipe_authorities(
            runner_identity, expected_image_id=proof_image_id
        )
        deployment = _controller_json(
            admin,
            controller_id,
            boundary.APPLIANCE_ENTRYPOINT,
            "inspect",
            "--config",
            boundary.RUNNER_CONFIG,
            "--container-id",
            controller_id,
        )
        if (
            not isinstance(deployment, Mapping)
            or deployment.get("controller_id") != controller_id
            or deployment.get("controller_image_id") != controller_image_id
            or deployment.get("engine_mode") != args.engine_mode
            or deployment.get("state_identity") != state_identity
            or deployment.get("forced_command")
            != ssh_forced_command(controller_id, engine_mode=args.engine_mode)
        ):
            raise ProofError("appliance deployment identity does not match")

        host_key = boundary._one_line(
            admin.run(["/usr/bin/cat", "/etc/ssh/ssh_host_ed25519_key.pub"]),
            subject="authenticated SSH host key",
        )
        host_key_parts = host_key.split()
        if (
            len(host_key_parts) < 2
            or host_key_parts[0] != "ssh-ed25519"
            or boundary.PUBLIC_KEY_RE.fullmatch(host_key_parts[1]) is None
        ):
            raise ProofError("authenticated SSH host key is invalid")
        host_label = (
            target.hostname
            if target.port == 22
            else f"[{target.hostname}]:{target.port}"
        )
        boundary._private_write(
            known_hosts,
            f"{host_label} ssh-ed25519 {host_key_parts[1]}\n".encode("ascii"),
        )
        boundary._run(
            runner,
            [
                str(keygen_binary),
                "-q",
                "-t",
                "ed25519",
                "-N",
                "",
                "-C",
                names.marker,
                "-f",
                str(key_path),
            ],
            home=proof_root,
        )
        public_key = public_path.read_text(encoding="ascii")
        expiry = (datetime.now(UTC) + timedelta(hours=4)).strftime("%Y%m%d%H%M%SZ")
        entry = boundary.forced_key_entry(
            public_key,
            forced_command=ssh_forced_command(
                controller_id, engine_mode=args.engine_mode
            ),
            marker=names.marker,
            expiry=expiry,
        ).encode("ascii")
        key_cleanup_needed = True
        boundary._install_key(admin, names, entry)
        execution.write_private_json(
            connection_path,
            {
                "account": forced_target.user,
                "git_binary": str(git_binary),
                "host": target.hostname,
                "identity_file": str(key_path),
                "known_hosts_file": str(known_hosts),
                "port": target.port,
                "remote_helper": boundary.RUNNER_ENTRYPOINT,
                "schema_version": 1,
                "ssh_binary": str(ssh_binary),
            },
        )
        restart_evidence: dict[str, object] = {"verified": False}

        def restart_controller() -> None:
            admin.run(
                [boundary.REMOTE_DOCKER, "restart", "--time", "5", controller_id],
                timeout=120,
            )
            observed = _controller_json(
                admin,
                controller_id,
                boundary.APPLIANCE_ENTRYPOINT,
                "inspect",
                "--config",
                boundary.RUNNER_CONFIG,
                "--container-id",
                controller_id,
            )
            if (
                not isinstance(observed, Mapping)
                or observed.get("controller_id") != controller_id
                or observed.get("deployment_sha256")
                != deployment.get("deployment_sha256")
                or observed.get("inspection_sha256")
                != deployment.get("inspection_sha256")
            ):
                raise ProofError("controller restart changed deployment identity")
            restart_evidence["verified"] = True

        matrix_args = argparse.Namespace(
            repository=repository,
            proof_root=proof_root / "matrix",
            proof_id=f"{args.proof_id}-matrix",
            connection_config=connection_path,
            image_id=proof_image_id,
            quality_recipe_sha256=recipes["m15-proof"],
            cancel_recipe_sha256=recipes["cancel-proof"],
            timeout_recipe_sha256=recipes["timeout-proof"],
            isolation_seed_recipe_sha256=recipes["isolation-seed"],
            isolation_check_recipe_sha256=recipes["isolation-check"],
            isolation_token=isolation_token,
            timeout_wait_seconds=15.0,
            confirmation="I_UNDERSTAND_THIS_USES_FORGE",
        )
        matrix_report = execution.run_proof(
            matrix_args, after_submit_uncertain=restart_controller
        )
        if restart_evidence["verified"] is not True:
            raise ProofError("controller restart proof did not run")
        execution_ids = matrix_execution_ids(matrix_report)
        job_inspections: list[dict[str, object]] = []
        all_sources: set[str] = set()
        for execution_id in execution_ids:
            name = "mgb-" + execution_id.removeprefix("rex_")
            raw = boundary._strict_json(
                admin.run(
                    [boundary.REMOTE_DOCKER, "container", "inspect", name]
                ).stdout,
                subject="remote job inspection",
            )
            if not isinstance(raw, list) or len(raw) != 1:
                raise ProofError("remote job inspection is invalid")
            inspected = inspect_job_container(
                raw[0],
                execution_id=execution_id,
                state_directory=state_directory,
                proof_image_id=proof_image_id,
            )
            sources = inspected["source_sha256"]
            assert isinstance(sources, list)
            if any(source in all_sources for source in sources):
                raise ProofError("remote jobs reused a host mount source")
            all_sources.update(sources)
            job_inspections.append(inspected)
        report = {
            "cleanup": "pending",
            "controller_image_id": controller_image_id,
            "controller_restart": restart_evidence,
            "deployment_sha256": deployment["deployment_sha256"],
            "engine_mode": args.engine_mode,
            "host_mgb_dependency": "absent",
            "inspection_sha256": deployment["inspection_sha256"],
            "job_container_count": len(job_inspections),
            "job_inspections": job_inspections,
            "matrix": matrix_report,
            "proof_id": args.proof_id,
            "proof_image_id": proof_image_id,
            "remote_images_retained": True,
            "runner_account": runner_account,
            "runner_uid": runner_uid,
            "schema_version": 1,
            "status": "passed",
        }
    except BaseException as exc:
        body_error = exc
        try:
            state_exists = admin.run(
                ["/usr/bin/test", "-e", state_directory], allow_failure=True
            )
            if state_exists.returncode == 0:
                inventory = _state_failure_inventory(
                    admin,
                    image=args.controller_image,
                    state_directory=state_directory,
                )
                execution.write_private_json(
                    proof_root / "failure-state.json",
                    {"jobs": inventory, "schema_version": 1},
                )
        except BaseException:
            body_error.add_note("bounded failure inventory was unavailable")
    finally:
        if key_cleanup_needed:
            try:
                boundary._remove_key(admin, names)
                key_cleanup_needed = False
            except BaseException:
                cleanup_errors.append("ephemeral SSH authorization")
        if state_claimed:
            try:
                state_exists = admin.run(
                    ["/usr/bin/test", "-e", state_directory], allow_failure=True
                )
                if state_exists.returncode == 0:
                    for execution_id in _state_execution_ids(
                        admin,
                        image=args.controller_image,
                        state_directory=state_directory,
                    ):
                        admin.run(
                            [
                                boundary.REMOTE_DOCKER,
                                "rm",
                                "--force",
                                "mgb-" + execution_id.removeprefix("rex_"),
                            ],
                            allow_failure=True,
                        )
            except BaseException:
                cleanup_errors.append("proof job containers")
        if controller_claimed:
            try:
                admin.run(
                    [boundary.REMOTE_DOCKER, "rm", "--force", names.container],
                    allow_failure=True,
                )
            except BaseException:
                cleanup_errors.append("proof controller")
        if config_volume_claimed:
            try:
                removed = admin.run(
                    [boundary.REMOTE_DOCKER, "volume", "rm", names.config_volume],
                    allow_failure=True,
                )
                if removed.returncode != 0:
                    cleanup_errors.append("proof config volume")
            except BaseException:
                cleanup_errors.append("proof config volume")
        if state_claimed:
            try:
                state_exists = admin.run(
                    ["/usr/bin/test", "-e", state_directory], allow_failure=True
                )
                if state_exists.returncode == 0:
                    boundary._remove_state_directory(
                        admin, args.controller_image, state_directory
                    )
            except BaseException:
                cleanup_errors.append("proof state directory")
        for path in (key_path, public_path):
            try:
                path.unlink(missing_ok=True)
            except OSError:
                cleanup_errors.append("ephemeral local key")
    if cleanup_errors:
        raise ProofError(
            "live appliance matrix cleanup failed: "
            + ", ".join(sorted(set(cleanup_errors)))
        ) from body_error
    if body_error is not None:
        if isinstance(
            body_error, (ProofError, boundary.ProofError, execution.LiveProofError)
        ):
            raise body_error
        raise ProofError("live appliance matrix failed") from body_error
    if report is None:
        raise ProofError("live appliance matrix produced no report")
    report["cleanup"] = "passed"
    _write_report(proof_root, report)
    return report


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description="Run the explicitly authorized M19B appliance job matrix"
    )
    parser.add_argument("--repository", required=True, type=Path)
    parser.add_argument("--proof-root", required=True, type=Path)
    parser.add_argument("--proof-id", required=True)
    parser.add_argument("--administrative-host", default="forge")
    parser.add_argument(
        "--controller-image",
        default="magic-glass-box/remote-runner:m19b4-dev",
    )
    parser.add_argument("--proof-image", default="magic-glass-box/m15-proof:m19b4-dev")
    parser.add_argument(
        "--engine-mode",
        choices=("rootless", "host_authority"),
        default="host_authority",
    )
    parser.add_argument("--runner-account", default="mgb-runner")
    parser.add_argument("--confirmation", required=True)
    return parser


def main(argv: Sequence[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    try:
        report = run_proof(args)
    except (
        ProofError,
        boundary.ProofError,
        execution.LiveProofError,
        ValueError,
    ) as exc:
        print(f"M19B appliance matrix failed: {exc}", file=sys.stderr)
        return 2
    except (OSError, subprocess.SubprocessError):
        print("M19B appliance matrix failed: operation failed", file=sys.stderr)
        return 2
    print(json.dumps(report, indent=2, sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
