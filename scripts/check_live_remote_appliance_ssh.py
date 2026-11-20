#!/usr/bin/env python3
from __future__ import annotations

import argparse
import hashlib
import json
import os
import re
import secrets
import shlex
import shutil
import stat
import subprocess
import sys
from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from pathlib import Path, PurePosixPath

from magic_glass_box.domain import canonical_json
from magic_glass_box.execution_provider import ExecutionJobSpec
from magic_glass_box.execution_provider_cli import (
    BoundedCommandResult,
    BoundedCommandRunner,
    ExecutionProviderCLIError,
    quote_ssh_config_path,
)
from magic_glass_box.remote_appliance import ssh_forced_command

MAX_OUTPUT_BYTES = 1024 * 1024
MAX_IMAGE_ARCHIVE_BYTES = 2 * 1024 * 1024 * 1024
CONFIRMATION = "I_UNDERSTAND_THIS_MODIFIES_FORGE_SSH"
PROOF_ID_RE = re.compile(r"^[a-z0-9][a-z0-9-]{7,31}$")
SSH_ALIAS_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_.-]{0,127}$")
HOST_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9.-]{0,252}$")
USER_RE = re.compile(r"^[A-Za-z0-9_][A-Za-z0-9_.-]{0,63}$")
IMAGE_REFERENCE_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_./:@-]{0,255}$")
IMAGE_ID_RE = re.compile(r"^sha256:[0-9a-f]{64}$")
SHA256_RE = re.compile(r"^[0-9a-f]{64}$")
CONTAINER_ID_RE = re.compile(r"^[0-9a-f]{64}$")
MARKER_RE = re.compile(r"^mgb-m19b[34]-[a-z0-9][a-z0-9-]{7,31}$")
EXPIRY_RE = re.compile(r"^[0-9]{14}Z$")
PUBLIC_KEY_RE = re.compile(r"^[A-Za-z0-9+/]+={0,3}$")
RUNNER_ENTRYPOINT = "/usr/local/bin/magic-glass-box-remote-runner"
RUNNER_CONFIG = "/etc/magic-glass-box/remote-runner.json"
APPLIANCE_ENTRYPOINT = "/usr/local/bin/magic-glass-box-remote-appliance"
REMOTE_DOCKER = "/usr/bin/docker"


class ProofError(RuntimeError):
    pass


@dataclass(frozen=True)
class SSHTarget:
    hostname: str
    user: str
    port: int


@dataclass(frozen=True)
class RemoteNames:
    container: str
    config_volume: str
    state_directory_leaf: str
    marker: str
    backup: str


@dataclass(frozen=True)
class RunnerAccount:
    handle: str
    uid: int
    gid: int
    home: str


def _strict_json(raw: bytes, *, subject: str) -> object:
    if not raw or len(raw) > MAX_OUTPUT_BYTES:
        raise ProofError(f"{subject} is invalid")
    try:
        return json.loads(raw.decode("utf-8", errors="strict"))
    except (UnicodeDecodeError, json.JSONDecodeError, RecursionError) as exc:
        raise ProofError(f"{subject} is invalid") from exc


def _private_write(path: Path, raw: bytes) -> None:
    try:
        descriptor = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        try:
            view = memoryview(raw)
            while view:
                written = os.write(descriptor, view)
                if written <= 0:
                    raise OSError("short private write")
                view = view[written:]
            os.fsync(descriptor)
        finally:
            os.close(descriptor)
    except OSError as exc:
        raise ProofError("private proof material could not be written") from exc


def parse_ssh_configuration(raw: bytes) -> SSHTarget:
    if not raw or len(raw) > MAX_OUTPUT_BYTES:
        raise ProofError("resolved SSH configuration is invalid")
    try:
        text = raw.decode("utf-8", errors="strict")
    except UnicodeDecodeError as exc:
        raise ProofError("resolved SSH configuration is invalid") from exc
    values: dict[str, str] = {}
    for line in text.splitlines():
        parts = line.split(None, 1)
        if len(parts) != 2:
            continue
        name, value = parts[0].lower(), parts[1].strip()
        if name not in {"hostname", "port", "user"}:
            continue
        if name in values and values[name] != value:
            raise ProofError("resolved SSH configuration is ambiguous")
        values[name] = value
    try:
        port = int(values["port"])
        hostname = values["hostname"]
        user = values["user"]
    except (KeyError, ValueError) as exc:
        raise ProofError("resolved SSH configuration is invalid") from exc
    if (
        HOST_RE.fullmatch(hostname) is None
        or hostname.endswith((".", "-"))
        or ".." in hostname
        or USER_RE.fullmatch(user) is None
        or user == "root"
        or not 1 <= port <= 65535
    ):
        raise ProofError("resolved SSH configuration is invalid")
    return SSHTarget(hostname=hostname, user=user, port=port)


def parse_runner_account(raw: bytes, *, expected_handle: str) -> RunnerAccount:
    if (
        not raw
        or len(raw) > MAX_OUTPUT_BYTES
        or USER_RE.fullmatch(expected_handle) is None
        or expected_handle == "root"
    ):
        raise ProofError("dedicated runner account is invalid")
    try:
        lines = raw.decode("utf-8", errors="strict").splitlines()
    except UnicodeDecodeError as exc:
        raise ProofError("dedicated runner account is invalid") from exc
    if len(lines) != 1:
        raise ProofError("dedicated runner account is invalid")
    fields = lines[0].split(":")
    if len(fields) != 7:
        raise ProofError("dedicated runner account is invalid")
    handle, _, uid_text, gid_text, _, home, shell = fields
    home_path = PurePosixPath(home)
    if (
        handle != expected_handle
        or fields[1] != "x"
        or re.fullmatch(r"[1-9][0-9]*", uid_text) is None
        or re.fullmatch(r"[1-9][0-9]*", gid_text) is None
        or int(uid_text) > 2**31 - 1
        or int(gid_text) > 2**31 - 1
        or not home_path.is_absolute()
        or home_path.as_posix() != home
        or home != f"/home/{handle}"
        or shell not in {"/bin/bash", "/bin/sh"}
    ):
        raise ProofError("dedicated runner account is invalid")
    return RunnerAccount(
        handle=handle,
        uid=int(uid_text),
        gid=int(gid_text),
        home=home,
    )


def assert_runner_groups(raw: bytes, *, account: RunnerAccount) -> None:
    if not isinstance(account, RunnerAccount) or not raw or len(raw) > 4096:
        raise ProofError("dedicated runner account groups are invalid")
    try:
        value = raw.decode("ascii", errors="strict").strip()
    except UnicodeDecodeError as exc:
        raise ProofError("dedicated runner account groups are invalid") from exc
    if value != str(account.gid):
        raise ProofError("dedicated runner account groups are invalid")


def rootless_socket_from_context(value: object, *, remote_uid: str) -> str:
    if (
        not isinstance(remote_uid, str)
        or re.fullmatch(r"[1-9][0-9]*", remote_uid) is None
        or int(remote_uid) > 2**31 - 1
        or not isinstance(value, list)
        or len(value) != 1
        or not isinstance(value[0], Mapping)
        or value[0].get("Name") != "rootless"
    ):
        raise ProofError("rootless Docker context is invalid")
    endpoints = value[0].get("Endpoints")
    if not isinstance(endpoints, Mapping):
        raise ProofError("rootless Docker context is invalid")
    docker = endpoints.get("docker")
    expected = f"unix:///run/user/{remote_uid}/docker.sock"
    if (
        not isinstance(docker, Mapping)
        or docker.get("Host") != expected
        or docker.get("SkipTLSVerify") is not False
    ):
        raise ProofError("rootless Docker context is invalid")
    return expected.removeprefix("unix://")


def assert_rootless_security_options(value: object) -> None:
    if (
        not isinstance(value, list)
        or not value
        or any(not isinstance(item, str) or not item for item in value)
        or value.count("name=rootless") != 1
    ):
        raise ProofError("rootless Docker engine is unavailable")


def rootless_socket_group(admin: object, *, image: str, socket_source: str) -> int:
    if (
        IMAGE_REFERENCE_RE.fullmatch(image) is None
        or re.fullmatch(r"/run/user/[1-9][0-9]*/docker[.]sock", socket_source) is None
    ):
        raise ProofError("rootless Docker socket group is invalid")
    result = admin.run(
        [
            REMOTE_DOCKER,
            "run",
            "--rm",
            "--user",
            "0:0",
            "--network",
            "none",
            "--read-only",
            "--cap-drop",
            "ALL",
            "--security-opt",
            "no-new-privileges",
            "--pids-limit",
            "16",
            "--memory",
            "67108864",
            "--entrypoint",
            "/usr/bin/stat",
            "--mount",
            f"type=bind,src={socket_source},dst=/var/run/docker.sock,readonly",
            image,
            "--format=%g",
            "/var/run/docker.sock",
        ]
    )
    group = _one_line(result, subject="rootless Docker socket group")
    if re.fullmatch(r"(?:0|[1-9][0-9]*)", group) is None or int(group) > 2**31 - 1:
        raise ProofError("rootless Docker socket group is invalid")
    return int(group)


def forced_key_entry(
    public_key: str,
    *,
    forced_command: str,
    marker: str,
    expiry: str,
) -> str:
    parts = public_key.strip().split()
    expected_suffix = f" {RUNNER_ENTRYPOINT} invoke --config {RUNNER_CONFIG}"
    controller_id = ""
    engine_mode = ""
    for candidate_mode, expected_prefix in (
        (
            "host_authority",
            f"{REMOTE_DOCKER} --context default exec -i --user 65532:65532 ",
        ),
        (
            "rootless",
            f"{REMOTE_DOCKER} --context rootless exec -i --user 65532:65532 ",
        ),
    ):
        candidate = forced_command.removeprefix(expected_prefix).removesuffix(
            expected_suffix
        )
        if boundary_id := (candidate if CONTAINER_ID_RE.fullmatch(candidate) else ""):
            controller_id = boundary_id
            engine_mode = candidate_mode
            break
    if (
        len(parts) < 2
        or parts[0] != "ssh-ed25519"
        or PUBLIC_KEY_RE.fullmatch(parts[1]) is None
        or MARKER_RE.fullmatch(marker) is None
        or EXPIRY_RE.fullmatch(expiry) is None
        or CONTAINER_ID_RE.fullmatch(controller_id) is None
        or forced_command != ssh_forced_command(controller_id, engine_mode=engine_mode)
        or any(mark in forced_command for mark in ('"', "\\", "\r", "\n"))
    ):
        raise ProofError("forced SSH key authority is invalid")
    try:
        datetime.strptime(expiry, "%Y%m%d%H%M%SZ").replace(tzinfo=UTC)
    except ValueError as exc:
        raise ProofError("forced SSH key authority is invalid") from exc
    return (
        f'restrict,expiry-time="{expiry}",command="{forced_command}" '
        f"ssh-ed25519 {parts[1]} {marker}\n"
    )


def dedicated_ssh_command(
    *,
    ssh_binary: Path,
    target: SSHTarget,
    identity_file: Path,
    known_hosts_file: Path,
    caller_command: str,
) -> list[str]:
    if (
        not ssh_binary.is_absolute()
        or not identity_file.is_absolute()
        or not known_hosts_file.is_absolute()
        or not caller_command
        or len(caller_command.encode("utf-8")) > 4096
        or any(mark in caller_command for mark in ("\x00", "\r", "\n"))
    ):
        raise ProofError("dedicated SSH invocation is invalid")
    try:
        known_hosts_option = quote_ssh_config_path(known_hosts_file)
        global_hosts_option = quote_ssh_config_path(Path(os.devnull))
    except ExecutionProviderCLIError as exc:
        raise ProofError("dedicated SSH invocation is invalid") from exc
    return [
        str(ssh_binary),
        "-F",
        os.devnull,
        "-T",
        "-o",
        "BatchMode=yes",
        "-o",
        "IdentitiesOnly=yes",
        "-o",
        "StrictHostKeyChecking=yes",
        "-o",
        "PasswordAuthentication=no",
        "-o",
        "KbdInteractiveAuthentication=no",
        "-o",
        "ClearAllForwardings=yes",
        "-o",
        "ForwardAgent=no",
        "-o",
        "RequestTTY=no",
        "-o",
        "PermitLocalCommand=no",
        "-o",
        "LogLevel=ERROR",
        "-o",
        "ConnectionAttempts=1",
        "-o",
        "ConnectTimeout=30",
        "-o",
        "ServerAliveInterval=15",
        "-o",
        "ServerAliveCountMax=2",
        "-o",
        "HostKeyAlgorithms=ssh-ed25519",
        "-o",
        f"UserKnownHostsFile={known_hosts_option}",
        "-o",
        f"GlobalKnownHostsFile={global_hosts_option}",
        "-i",
        str(identity_file),
        "-p",
        str(target.port),
        f"{target.user}@{target.hostname}",
        caller_command,
    ]


def appliance_config(
    *,
    controller_image_id: str,
    state_identity: str,
    socket_group: int,
    state_directory: str,
    engine_mode: str = "host_authority",
) -> bytes:
    state_path = PurePosixPath(state_directory)
    if (
        IMAGE_ID_RE.fullmatch(controller_image_id) is None
        or SHA256_RE.fullmatch(state_identity) is None
        or isinstance(socket_group, bool)
        or not isinstance(socket_group, int)
        or not 0 <= socket_group <= 2**31 - 1
        or engine_mode not in {"rootless", "host_authority"}
        or not state_path.is_absolute()
        or state_path.as_posix() != state_directory
        or state_directory == "/"
        or len(state_directory.encode("utf-8")) > 4096
        or any(mark in state_directory for mark in (",", "\x00", "\r", "\n"))
    ):
        raise ProofError("appliance configuration authority is invalid")
    value = {
        "deployment": {
            "accept_host_authority": engine_mode == "host_authority",
            "controller_cpu_millis": 2000,
            "controller_image_id": controller_image_id,
            "controller_memory_bytes": 536870912,
            "controller_pids_limit": 128,
            "engine_mode": engine_mode,
            "protocol_version": 1,
            "state_identity": state_identity,
        },
        "docker_binary": "/usr/bin/docker",
        "git_binary": "/usr/bin/git",
        "recipes": {
            "quality": {
                "command": ["/usr/bin/true"],
                "cpu_millis": 1000,
                "image_id": "sha256:" + "5" * 64,
                "max_artifact_bytes": 1048576,
                "max_artifacts": 100,
                "memory_bytes": 268435456,
                "pids_limit": 64,
                "stop_seconds": 5,
                "timeout_seconds": 300,
            }
        },
        "repositories": ["proof/appliance"],
        "schema_version": 2,
        "state_directory": state_directory,
    }
    return (canonical_json(value) + "\n").encode("utf-8")


def forced_probe_request(
    runner_identity: object,
    *,
    deadline: str,
) -> bytes:
    if not isinstance(runner_identity, Mapping):
        raise ProofError("runner probe authority is invalid")
    repositories = runner_identity.get("repositories")
    recipes = runner_identity.get("recipes")
    if repositories != ["proof/appliance"] or not isinstance(recipes, list):
        raise ProofError("runner probe authority is invalid")
    matches = [
        recipe
        for recipe in recipes
        if isinstance(recipe, Mapping) and recipe.get("recipe_id") == "quality"
    ]
    if len(matches) != 1 or set(matches[0]) != {
        "image_id",
        "recipe_id",
        "recipe_sha256",
    }:
        raise ProofError("runner probe authority is invalid")
    recipe = matches[0]
    image_id = recipe["image_id"]
    recipe_sha256 = recipe["recipe_sha256"]
    try:
        parsed_deadline = datetime.fromisoformat(deadline)
    except (TypeError, ValueError) as exc:
        raise ProofError("runner probe authority is invalid") from exc
    if (
        not isinstance(image_id, str)
        or IMAGE_ID_RE.fullmatch(image_id) is None
        or not isinstance(recipe_sha256, str)
        or SHA256_RE.fullmatch(recipe_sha256) is None
        or parsed_deadline.tzinfo is None
    ):
        raise ProofError("runner probe authority is invalid")
    job = ExecutionJobSpec(
        operation_id="sop_" + "1" * 32,
        mapping_name="appliance-proof",
        repository="proof/appliance",
        candidate_id="cnd_" + "2" * 32,
        object_format="sha1",
        base_revision="a" * 40,
        candidate_revision="b" * 40,
        recipe_id="quality",
        recipe_sha256=recipe_sha256,
        image_id=image_id,
    )
    request = {
        "action": "inspect",
        "candidate_archive": None,
        "deadline": deadline,
        "execution_id": "rex_" + "9" * 32,
        "job": job.to_dict(),
        "schema_version": 1,
    }
    return canonical_json(request).encode("utf-8")


def remote_names(proof_id: str, *, checkpoint: int = 3) -> RemoteNames:
    if PROOF_ID_RE.fullmatch(proof_id) is None or checkpoint not in {3, 4}:
        raise ProofError("proof identity is invalid")
    stem = f"mgb-m19b{checkpoint}-{proof_id}"
    return RemoteNames(
        container=stem,
        config_volume=f"{stem}-config",
        state_directory_leaf=f"{stem}-state",
        marker=stem,
        backup=f"authorized_keys.{stem}.backup",
    )


def remote_state_directory(remote_home: str, names: RemoteNames) -> str:
    home = PurePosixPath(remote_home)
    if (
        not home.is_absolute()
        or home.as_posix() != remote_home
        or remote_home == "/"
        or len(remote_home.encode("utf-8")) > 2048
        or any(mark in remote_home for mark in (",", "\x00", "\r", "\n"))
    ):
        raise ProofError("remote home directory is invalid")
    return (
        home
        / ".local"
        / "state"
        / "magic-glass-box"
        / "remote-appliance-proofs"
        / names.state_directory_leaf
    ).as_posix()


def _environment(*, home: Path) -> dict[str, str]:
    return {
        "HOME": str(home),
        "LANG": "C",
        "LC_ALL": "C",
        "PATH": os.defpath,
    }


def _required_executable(name: str) -> Path:
    value = shutil.which(name)
    if value is None:
        raise ProofError(f"required {name} executable is unavailable")
    return Path(value).resolve()


def _run(
    runner: BoundedCommandRunner,
    command: list[str],
    *,
    input_bytes: bytes = b"",
    timeout: float = 60.0,
    home: Path,
    allow_failure: bool = False,
) -> BoundedCommandResult:
    try:
        result = runner.run(
            command,
            input_bytes=input_bytes,
            timeout=timeout,
            stdout_limit=MAX_OUTPUT_BYTES,
            stderr_limit=MAX_OUTPUT_BYTES,
            environment=_environment(home=home),
        )
    except (OSError, subprocess.SubprocessError, TimeoutError) as exc:
        raise ProofError("bounded proof command failed") from exc
    if result.returncode != 0 and not allow_failure:
        raise ProofError("bounded proof command was rejected")
    return result


class RemoteAdmin:
    def __init__(
        self,
        *,
        ssh_binary: Path,
        alias: str,
        runner: BoundedCommandRunner,
        home: Path,
        docker_context: str | None = None,
        remote_account: RunnerAccount | None = None,
    ) -> None:
        if (
            SSH_ALIAS_RE.fullmatch(alias) is None
            or docker_context
            not in {
                None,
                "default",
                "rootless",
            }
            or remote_account is not None
            and (
                not isinstance(remote_account, RunnerAccount)
                or docker_context != "rootless"
            )
        ):
            raise ProofError("administrative SSH alias is invalid")
        self.ssh_binary = ssh_binary
        self.alias = alias
        self.runner = runner
        self.home = home
        self.docker_context = docker_context
        self.remote_account = remote_account

    def command(self, arguments: Sequence[str]) -> list[str]:
        if not arguments or any(
            not isinstance(item, str) or not item for item in arguments
        ):
            raise ProofError("remote administrative command is invalid")
        remote_arguments = list(arguments)
        if self.docker_context is not None and remote_arguments[0] == REMOTE_DOCKER:
            remote_arguments = [
                REMOTE_DOCKER,
                "--context",
                self.docker_context,
                *remote_arguments[1:],
            ]
        if self.remote_account is not None:
            remote_arguments = [
                "/usr/bin/sudo",
                "-n",
                "-u",
                self.remote_account.handle,
                "-H",
                "--",
                "/usr/bin/env",
                f"XDG_RUNTIME_DIR=/run/user/{self.remote_account.uid}",
                *remote_arguments,
            ]
        return [
            str(self.ssh_binary),
            "-T",
            "-o",
            "BatchMode=yes",
            "-o",
            "ClearAllForwardings=yes",
            "-o",
            "ForwardAgent=no",
            "-o",
            "RequestTTY=no",
            self.alias,
            shlex.join(remote_arguments),
        ]

    def run(
        self,
        arguments: Sequence[str],
        *,
        input_bytes: bytes = b"",
        timeout: float = 60.0,
        allow_failure: bool = False,
    ) -> BoundedCommandResult:
        return _run(
            self.runner,
            self.command(arguments),
            input_bytes=input_bytes,
            timeout=timeout,
            home=self.home,
            allow_failure=allow_failure,
        )


def _one_line(result: BoundedCommandResult, *, subject: str) -> str:
    try:
        value = result.stdout.decode("utf-8", errors="strict").strip()
    except UnicodeDecodeError as exc:
        raise ProofError(f"{subject} is invalid") from exc
    if not value or "\n" in value or "\r" in value:
        raise ProofError(f"{subject} is invalid")
    return value


def _initialize_state_directory(
    admin: RemoteAdmin, image: str, state_directory: str
) -> None:
    parent = PurePosixPath(state_directory).parent.as_posix()
    admin.run(["/usr/bin/mkdir", "-p", parent])
    admin.run(["/usr/bin/mkdir", state_directory])
    program = (
        "import os; "
        "os.chown('/state',65532,65532); os.chmod('/state',0o700); "
        "fd=os.open('/state/.initialized',os.O_WRONLY|os.O_CREAT|os.O_EXCL,0o600); "
        "os.close(fd); os.chown('/state/.initialized',65532,65532)"
    )
    admin.run(
        [
            REMOTE_DOCKER,
            "run",
            "--rm",
            "--user",
            "0:0",
            "--network",
            "none",
            "--entrypoint",
            "/usr/local/bin/python",
            "--mount",
            f"type=bind,src={state_directory},dst=/state",
            image,
            "-c",
            program,
        ],
        timeout=120,
    )


def _remove_state_directory(
    admin: RemoteAdmin, image: str, state_directory: str
) -> None:
    program = (
        "import os,shutil; "
        "[(shutil.rmtree('/state/'+name) if "
        "os.path.isdir('/state/'+name) and not os.path.islink('/state/'+name) "
        "else os.unlink('/state/'+name)) for name in os.listdir('/state')]"
    )
    result = admin.run(
        [
            REMOTE_DOCKER,
            "run",
            "--rm",
            "--user",
            "0:0",
            "--network",
            "none",
            "--entrypoint",
            "/usr/local/bin/python",
            "--mount",
            f"type=bind,src={state_directory},dst=/state",
            image,
            "-c",
            program,
        ],
        timeout=120,
        allow_failure=True,
    )
    if result.returncode != 0:
        raise ProofError("proof state cleanup failed")
    removed = admin.run(["/usr/bin/rmdir", state_directory], allow_failure=True)
    if removed.returncode != 0:
        raise ProofError("proof state cleanup failed")


def _write_config_volume(
    admin: RemoteAdmin, image: str, volume: str, config: bytes
) -> None:
    program = (
        "import os,sys; raw=sys.stdin.buffer.read(1048577); "
        "assert 0<len(raw)<=1048576; path='/config/remote-runner.json'; "
        "fd=os.open(path,os.O_WRONLY|os.O_CREAT|os.O_EXCL,0o600); "
        "written=os.write(fd,raw); assert written==len(raw); "
        "os.fsync(fd); os.close(fd); os.chown(path,65532,65532)"
    )
    admin.run(
        [
            REMOTE_DOCKER,
            "run",
            "--rm",
            "--interactive",
            "--user",
            "0:0",
            "--network",
            "none",
            "--entrypoint",
            "/usr/local/bin/python",
            "--mount",
            f"type=volume,src={volume},dst=/config",
            image,
            "-c",
            program,
        ],
        input_bytes=config,
        timeout=120,
    )


def _create_controller_arguments(
    *,
    names: RemoteNames,
    image: str,
    socket_group: int,
    state_directory: str,
    socket_source: str = "/var/run/docker.sock",
) -> list[str]:
    socket_path = PurePosixPath(socket_source)
    if (
        isinstance(socket_group, bool)
        or not isinstance(socket_group, int)
        or not 0 <= socket_group <= 2**31 - 1
        or not socket_path.is_absolute()
        or socket_path.as_posix() != socket_source
        or socket_source == "/"
        or any(mark in socket_source for mark in (",", "\x00", "\r", "\n"))
    ):
        raise ProofError("controller Docker socket authority is invalid")
    return [
        REMOTE_DOCKER,
        "create",
        "--name",
        names.container,
        "--read-only",
        "--network",
        "none",
        "--cap-drop",
        "ALL",
        "--security-opt",
        "no-new-privileges",
        "--user",
        "65532:65532",
        "--group-add",
        str(socket_group),
        "--cpus",
        "2.000",
        "--memory",
        "536870912",
        "--pids-limit",
        "128",
        "--restart",
        "unless-stopped",
        "--log-driver",
        "none",
        "--mount",
        f"type=volume,src={names.config_volume},dst=/etc/magic-glass-box,readonly",
        "--mount",
        f"type=bind,src={state_directory},dst={state_directory}",
        "--mount",
        f"type=bind,src={socket_source},dst=/var/run/docker.sock",
        image,
    ]


def _install_key(admin: RemoteAdmin, names: RemoteNames, entry: bytes) -> None:
    script = f"""set -eu
umask 077
directory="$HOME/.ssh"
file="$directory/authorized_keys"
backup="$directory/{names.backup}"
mkdir -p "$directory"
chmod 700 "$directory"
if [ ! -e "$file" ]; then : > "$file"; fi
test -f "$file"
test ! -e "$backup"
if grep -F -- {shlex.quote(names.marker)} "$file" >/dev/null; then exit 71; fi
cp -p -- "$file" "$backup"
if [ -s "$file" ] && [ -n "$(tail -c 1 "$file")" ]; then printf '\n' >> "$file"; fi
cat >> "$file"
chmod 600 "$file"
"""
    admin.run(["/bin/sh", "-c", script], input_bytes=entry)


def _assert_key_slot_clear(admin: RemoteAdmin, names: RemoteNames) -> None:
    script = f"""set -eu
directory="$HOME/.ssh"
file="$directory/authorized_keys"
backup="$directory/{names.backup}"
test ! -e "$backup"
if [ -e "$file" ] && grep -F -- {shlex.quote(names.marker)} "$file" >/dev/null; then
    exit 71
fi
"""
    admin.run(["/bin/sh", "-c", script])


def _remove_key(admin: RemoteAdmin, names: RemoteNames) -> None:
    marker = shlex.quote(names.marker)
    script = f"""set -eu
umask 077
directory="$HOME/.ssh"
file="$directory/authorized_keys"
backup="$directory/{names.backup}"
temporary="$directory/.authorized_keys.{names.marker}.tmp"
if [ ! -e "$backup" ]; then
    if [ ! -e "$file" ] || ! grep -F -- {marker} "$file" >/dev/null; then
        exit 0
    fi
    exit 72
fi
test -f "$file"
test ! -e "$temporary"
count=$(grep -F -c -- {marker} "$file" || true)
if [ "$count" -eq 0 ]; then
    cmp -s -- "$file" "$backup"
    rm -f -- "$backup"
    exit 0
fi
test "$count" -eq 1
awk -v marker={marker} 'index($0, marker) == 0 {{ print }}' \
    "$file" > "$temporary"
chmod 600 "$temporary"
mv -f -- "$temporary" "$file"
rm -f -- "$backup"
"""
    admin.run(["/bin/sh", "-c", script])


def _stream_image(
    *,
    docker_binary: Path,
    admin: RemoteAdmin,
    image: str,
    proof_root: Path,
) -> None:
    archive = proof_root / "controller-image.tar"
    save_stdout = proof_root / "image-save.stdout"
    save_stderr = proof_root / "image-save.stderr"
    load_stdout = proof_root / "image-load.stdout"
    load_stderr = proof_root / "image-load.stderr"
    try:
        with save_stdout.open("xb") as stdout, save_stderr.open("xb") as stderr:
            completed = subprocess.run(  # noqa: S603 - exact local Docker argv.
                [
                    str(docker_binary),
                    "image",
                    "save",
                    "--output",
                    str(archive),
                    image,
                ],
                stdin=subprocess.DEVNULL,
                stdout=stdout,
                stderr=stderr,
                check=False,
                timeout=600,
                env=_environment(home=proof_root),
            )
        if completed.returncode != 0:
            raise ProofError("controller image export failed")
        os.chmod(archive, 0o600)
        info = archive.stat()
        if (
            not stat.S_ISREG(info.st_mode)
            or info.st_nlink != 1
            or not 1 <= info.st_size <= MAX_IMAGE_ARCHIVE_BYTES
        ):
            raise ProofError("controller image archive is invalid")
        with (
            archive.open("rb") as source,
            load_stdout.open("xb") as stdout,
            load_stderr.open("xb") as stderr,
        ):
            loaded = subprocess.run(  # noqa: S603 - fixed admin SSH command.
                admin.command([REMOTE_DOCKER, "image", "load"]),
                stdin=source,
                stdout=stdout,
                stderr=stderr,
                check=False,
                timeout=600,
                env=_environment(home=admin.home),
            )
        if loaded.returncode != 0:
            raise ProofError("controller image transfer failed")
        for output in (save_stdout, save_stderr, load_stdout, load_stderr):
            if output.stat().st_size > MAX_OUTPUT_BYTES:
                raise ProofError("controller image transfer output is oversized")
    except (OSError, subprocess.SubprocessError) as exc:
        raise ProofError("controller image transfer failed") from exc
    finally:
        try:
            archive.unlink(missing_ok=True)
        except OSError as exc:
            raise ProofError("controller image archive cleanup failed") from exc


def _assert_remote_names_clear(
    admin: RemoteAdmin, names: RemoteNames, *, state_directory: str
) -> None:
    container = admin.run(
        [REMOTE_DOCKER, "container", "inspect", names.container],
        allow_failure=True,
    )
    if container.returncode == 0:
        raise ProofError("proof controller name is already in use")
    observed = admin.run(
        [REMOTE_DOCKER, "volume", "inspect", names.config_volume],
        allow_failure=True,
    )
    if observed.returncode == 0:
        raise ProofError("proof volume name is already in use")
    state = admin.run(["/usr/bin/test", "!", "-e", state_directory], allow_failure=True)
    if state.returncode != 0:
        raise ProofError("proof state directory is already in use")


def _probe(
    *,
    runner: BoundedCommandRunner,
    command: list[str],
    request: bytes,
    proof_root: Path,
    expect_success: bool,
) -> BoundedCommandResult:
    result = _run(
        runner,
        command,
        input_bytes=request,
        timeout=45,
        home=proof_root,
        allow_failure=True,
    )
    if expect_success:
        if result.returncode != 0:
            diagnostic = proof_root / "forced-probe-failure.stderr"
            _private_write(diagnostic, result.stderr or b"no SSH diagnostic\n")
            raise ProofError("forced SSH probe was rejected")
        response = _strict_json(result.stdout, subject="forced SSH probe response")
        if response != {"outcome": "not_found", "result": None, "schema_version": 1}:
            raise ProofError("forced SSH probe response is invalid")
    elif result.returncode == 0:
        raise ProofError("unavailable forced SSH controller was accepted")
    return result


def _prepare_root(path: Path) -> Path:
    root = path.expanduser().absolute()
    if root.exists() or root.is_symlink():
        raise ProofError("proof root already exists")
    try:
        root.mkdir(mode=0o700, parents=True)
        os.chmod(root, 0o700)
    except OSError as exc:
        raise ProofError("proof root could not be created") from exc
    return root


def _write_report(root: Path, value: Mapping[str, object]) -> None:
    raw = (json.dumps(value, indent=2, sort_keys=True) + "\n").encode("utf-8")
    _private_write(root / "report.json", raw)


def run_proof(args: argparse.Namespace) -> dict[str, object]:
    if args.confirmation != CONFIRMATION:
        raise ProofError("explicit Forge SSH confirmation is required")
    if (
        PROOF_ID_RE.fullmatch(args.proof_id) is None
        or SSH_ALIAS_RE.fullmatch(args.administrative_host) is None
        or IMAGE_REFERENCE_RE.fullmatch(args.image) is None
    ):
        raise ProofError("live proof arguments are invalid")
    proof_root = _prepare_root(args.proof_root)
    names = remote_names(args.proof_id)
    runner = BoundedCommandRunner()
    ssh_binary = _required_executable("ssh")
    docker_binary = _required_executable("docker")
    keygen_binary = _required_executable("ssh-keygen")
    local_home = Path.home()
    resolved = _run(
        runner,
        [str(ssh_binary), "-G", args.administrative_host],
        home=local_home,
    )
    target = parse_ssh_configuration(resolved.stdout)
    admin = RemoteAdmin(
        ssh_binary=ssh_binary,
        alias=args.administrative_host,
        runner=runner,
        home=local_home,
        docker_context="default",
    )
    remote_uid = _one_line(
        admin.run(["/usr/bin/id", "-u"]), subject="remote administrative user"
    )
    if not remote_uid.isdigit() or remote_uid == "0":
        raise ProofError("remote appliance account must be non-root")
    host_runner = admin.run(
        ["/bin/sh", "-c", f"command -v {RUNNER_ENTRYPOINT.rsplit('/', 1)[1]}"],
        allow_failure=True,
    )
    if host_runner.returncode == 0:
        raise ProofError("host-installed MGB runner is still present")
    remote_home = _one_line(
        admin.run(["/usr/bin/printenv", "HOME"]),
        subject="remote home directory",
    )
    state_directory = remote_state_directory(remote_home, names)

    local_image_id = _one_line(
        _run(
            runner,
            [str(docker_binary), "image", "inspect", args.image, "--format={{.Id}}"],
            home=proof_root,
        ),
        subject="local controller image identity",
    )
    if IMAGE_ID_RE.fullmatch(local_image_id) is None:
        raise ProofError("local controller image identity is invalid")
    existing_image = admin.run(
        [REMOTE_DOCKER, "image", "inspect", args.image, "--format={{.Id}}"],
        allow_failure=True,
    )
    if existing_image.returncode == 0:
        if (
            _one_line(existing_image, subject="existing remote image identity")
            != local_image_id
        ):
            raise ProofError("remote controller image tag is already different")
    else:
        _stream_image(
            docker_binary=docker_binary,
            admin=admin,
            image=args.image,
            proof_root=proof_root,
        )
    remote_image_id = _one_line(
        admin.run([REMOTE_DOCKER, "image", "inspect", args.image, "--format={{.Id}}"]),
        subject="remote controller image identity",
    )
    if remote_image_id != local_image_id:
        raise ProofError("transferred controller image identity does not match")
    socket_group_text = _one_line(
        admin.run(["/usr/bin/stat", "--format=%g", "/var/run/docker.sock"]),
        subject="remote Docker socket group",
    )
    if not socket_group_text.isdigit():
        raise ProofError("remote Docker socket group is invalid")
    socket_group = int(socket_group_text)
    state_identity = secrets.token_hex(32)
    config = appliance_config(
        controller_image_id=remote_image_id,
        state_identity=state_identity,
        socket_group=socket_group,
        state_directory=state_directory,
    )

    _assert_remote_names_clear(admin, names, state_directory=state_directory)
    _assert_key_slot_clear(admin, names)
    remote_names_claimed = True
    key_cleanup_needed = False
    volumes: list[str] = []
    key_path = proof_root / "id_ed25519"
    public_path = proof_root / "id_ed25519.pub"
    known_hosts = proof_root / "known_hosts"
    cleanup_errors: list[str] = []
    report: dict[str, object] | None = None
    body_error: BaseException | None = None
    try:
        volumes.append(names.config_volume)
        admin.run([REMOTE_DOCKER, "volume", "create", names.config_volume])
        _initialize_state_directory(admin, args.image, state_directory)
        _write_config_volume(admin, args.image, names.config_volume, config)
        created = _one_line(
            admin.run(
                _create_controller_arguments(
                    names=names,
                    image=args.image,
                    socket_group=socket_group,
                    state_directory=state_directory,
                )
            ),
            subject="controller creation",
        )
        if CONTAINER_ID_RE.fullmatch(created) is None:
            raise ProofError("controller identity is invalid")
        admin.run([REMOTE_DOCKER, "start", created])

        runner_document = _strict_json(
            admin.run(
                [
                    REMOTE_DOCKER,
                    "exec",
                    "-i",
                    "--user",
                    "65532:65532",
                    created,
                    RUNNER_ENTRYPOINT,
                    "inspect",
                    "--config",
                    RUNNER_CONFIG,
                ]
            ).stdout,
            subject="runner identity",
        )
        if (
            not isinstance(runner_document, dict)
            or runner_document.get("status") != "configured"
            or not isinstance(runner_document.get("runner"), dict)
        ):
            raise ProofError("runner identity is invalid")
        runner_identity = runner_document["runner"]
        deployment = _strict_json(
            admin.run(
                [
                    REMOTE_DOCKER,
                    "exec",
                    "-i",
                    created,
                    APPLIANCE_ENTRYPOINT,
                    "inspect",
                    "--config",
                    RUNNER_CONFIG,
                    "--container-id",
                    created,
                ]
            ).stdout,
            subject="appliance deployment identity",
        )
        if (
            not isinstance(deployment, dict)
            or deployment.get("controller_id") != created
            or deployment.get("controller_image_id") != remote_image_id
            or deployment.get("engine_mode") != "host_authority"
            or deployment.get("state_identity") != state_identity
            or deployment.get("forced_command") != ssh_forced_command(created)
        ):
            raise ProofError("appliance deployment identity does not match")

        host_key = _one_line(
            admin.run(["/usr/bin/cat", "/etc/ssh/ssh_host_ed25519_key.pub"]),
            subject="authenticated SSH host key",
        )
        host_key_parts = host_key.split()
        if (
            len(host_key_parts) < 2
            or host_key_parts[0] != "ssh-ed25519"
            or PUBLIC_KEY_RE.fullmatch(host_key_parts[1]) is None
        ):
            raise ProofError("authenticated SSH host key is invalid")
        host_label = (
            target.hostname
            if target.port == 22
            else f"[{target.hostname}]:{target.port}"
        )
        _private_write(
            known_hosts,
            f"{host_label} ssh-ed25519 {host_key_parts[1]}\n".encode("ascii"),
        )
        _run(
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
        try:
            public_key = public_path.read_text(encoding="ascii")
        except (OSError, UnicodeError) as exc:
            raise ProofError("ephemeral SSH public key is unavailable") from exc
        expiry = (datetime.now(UTC) + timedelta(hours=1)).strftime("%Y%m%d%H%M%SZ")
        entry = forced_key_entry(
            public_key,
            forced_command=ssh_forced_command(created),
            marker=names.marker,
            expiry=expiry,
        ).encode("ascii")
        key_cleanup_needed = True
        _install_key(admin, names, entry)

        caller_marker = f"/tmp/{names.marker}-must-not-exist"  # noqa: S108
        absent_before = admin.run(
            ["/usr/bin/test", "!", "-e", caller_marker], allow_failure=True
        )
        if absent_before.returncode != 0:
            raise ProofError("caller-command marker already exists")
        caller_command = f"touch {caller_marker}"
        dedicated = dedicated_ssh_command(
            ssh_binary=ssh_binary,
            target=target,
            identity_file=key_path,
            known_hosts_file=known_hosts,
            caller_command=caller_command,
        )
        deadline = (datetime.now(UTC) + timedelta(minutes=10)).isoformat(
            timespec="microseconds"
        )
        request = forced_probe_request(runner_identity, deadline=deadline)
        _probe(
            runner=runner,
            command=dedicated,
            request=request,
            proof_root=proof_root,
            expect_success=True,
        )
        absent_after = admin.run(
            ["/usr/bin/test", "!", "-e", caller_marker], allow_failure=True
        )
        if absent_after.returncode != 0:
            raise ProofError("caller SSH command executed outside the controller")

        admin.run([REMOTE_DOCKER, "stop", "--time", "5", created])
        _probe(
            runner=runner,
            command=dedicated,
            request=request,
            proof_root=proof_root,
            expect_success=False,
        )
        admin.run([REMOTE_DOCKER, "start", created])
        _probe(
            runner=runner,
            command=dedicated,
            request=request,
            proof_root=proof_root,
            expect_success=True,
        )

        admin.run([REMOTE_DOCKER, "rm", "--force", created])
        _probe(
            runner=runner,
            command=dedicated,
            request=request,
            proof_root=proof_root,
            expect_success=False,
        )
        replacement = _one_line(
            admin.run(
                _create_controller_arguments(
                    names=names,
                    image=args.image,
                    socket_group=socket_group,
                    state_directory=state_directory,
                )
            ),
            subject="replacement controller creation",
        )
        if CONTAINER_ID_RE.fullmatch(replacement) is None or replacement == created:
            raise ProofError("replacement controller identity is invalid")
        admin.run([REMOTE_DOCKER, "start", replacement])
        _probe(
            runner=runner,
            command=dedicated,
            request=request,
            proof_root=proof_root,
            expect_success=False,
        )
        report = {
            "caller_command": "ignored",
            "controller_image_id": remote_image_id,
            "deployment_sha256": deployment["deployment_sha256"],
            "engine_mode": "host_authority",
            "forced_command_sha256": hashlib.sha256(
                ssh_forced_command(created).encode("utf-8")
            ).hexdigest(),
            "host_mgb_dependency": "absent",
            "inspection_sha256": deployment["inspection_sha256"],
            "missing_controller": "rejected",
            "proof_id": args.proof_id,
            "remote_image_retained": True,
            "schema_version": 1,
            "stopped_controller": "rejected",
            "substituted_controller": "rejected",
            "status": "passed",
        }
    except BaseException as exc:  # cleanup must run for every interrupted proof
        body_error = exc
    finally:
        if key_cleanup_needed:
            try:
                _remove_key(admin, names)
                key_cleanup_needed = False
            except BaseException:
                cleanup_errors.append("ephemeral SSH authorization")
        if remote_names_claimed:
            try:
                admin.run(
                    [REMOTE_DOCKER, "rm", "--force", names.container],
                    allow_failure=True,
                )
            except BaseException:
                cleanup_errors.append("proof controller")
        for volume in reversed(volumes):
            try:
                result = admin.run(
                    [REMOTE_DOCKER, "volume", "rm", volume], allow_failure=True
                )
                if result.returncode != 0:
                    cleanup_errors.append("proof volume")
            except BaseException:
                cleanup_errors.append("proof volume")
        if remote_names_claimed:
            try:
                state_exists = admin.run(
                    ["/usr/bin/test", "-e", state_directory], allow_failure=True
                )
                if state_exists.returncode == 0:
                    _remove_state_directory(admin, args.image, state_directory)
            except BaseException:
                cleanup_errors.append("proof state directory")
        for path in (key_path, public_path):
            try:
                path.unlink(missing_ok=True)
            except OSError:
                cleanup_errors.append("ephemeral local key")
    if cleanup_errors:
        raise ProofError(
            "live proof cleanup failed: " + ", ".join(sorted(set(cleanup_errors)))
        ) from body_error
    if body_error is not None:
        if isinstance(body_error, ProofError):
            raise body_error
        raise ProofError("live forced-SSH proof failed") from body_error
    if report is None:
        raise ProofError("live forced-SSH proof produced no report")
    _write_report(proof_root, report)
    return report


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description="Run the explicitly authorized M19B forced-SSH appliance proof"
    )
    parser.add_argument("--administrative-host", default="forge")
    parser.add_argument("--image", default="magic-glass-box/remote-runner:m19b-dev")
    parser.add_argument("--proof-id", required=True)
    parser.add_argument("--proof-root", required=True, type=Path)
    parser.add_argument("--confirmation", required=True)
    return parser


def main(argv: Sequence[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    try:
        report = run_proof(args)
    except ProofError as exc:
        print(f"M19B forced-SSH proof failed: {exc}", file=sys.stderr)
        return 2
    except (OSError, subprocess.SubprocessError):
        print("M19B forced-SSH proof failed: operation failed", file=sys.stderr)
        return 2
    print(json.dumps(report, indent=2, sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
