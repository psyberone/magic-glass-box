#!/usr/bin/env python3
from __future__ import annotations

import argparse
import json
import secrets
import shutil
import subprocess
import sys
import tempfile
from collections.abc import Sequence
from pathlib import Path


class ProofError(RuntimeError):
    pass


def docker_executable() -> str:
    value = shutil.which("docker")
    if value is None:
        raise ProofError("Docker is unavailable")
    return value


def docker(arguments: Sequence[str], *, input_bytes: bytes = b"") -> bytes:
    try:
        result = subprocess.run(  # noqa: S603 - the executable and argv are fixed.
            [docker_executable(), *arguments],
            input=input_bytes,
            capture_output=True,
            check=False,
            timeout=180,
        )
    except (OSError, subprocess.TimeoutExpired) as exc:
        raise ProofError("Docker invocation failed") from exc
    if result.returncode != 0:
        message = result.stderr.decode("utf-8", errors="replace").strip()
        raise ProofError(f"Docker invocation failed: {message[:1000]}")
    return result.stdout


def exact_json(raw: bytes, *, subject: str) -> object:
    try:
        return json.loads(raw.decode("utf-8", errors="strict"))
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise ProofError(f"{subject} is invalid") from exc


def appliance_config(
    *, controller_image_id: str, state_identity: str, state_directory: Path
) -> bytes:
    value = {
        "deployment": {
            "accept_host_authority": True,
            "controller_cpu_millis": 2000,
            "controller_image_id": controller_image_id,
            "controller_memory_bytes": 536870912,
            "controller_pids_limit": 128,
            "engine_mode": "host_authority",
            "protocol_version": 1,
            "state_identity": state_identity,
        },
        "docker_binary": "/usr/bin/docker",
        "git_binary": "/usr/bin/git",
        "recipes": {
            "quality": {
                "command": ["make", "quality"],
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
        "state_directory": str(state_directory),
    }
    return (json.dumps(value, sort_keys=True, separators=(",", ":")) + "\n").encode()


def initialize_state_directory(image: str, state_directory: Path) -> None:
    program = (
        "import os; "
        "os.chown('/state',65532,65532); "
        "os.chmod('/state',0o700); "
        "fd=os.open('/state/.initialized',"
        "os.O_WRONLY|os.O_CREAT|os.O_EXCL,0o600); "
        "os.close(fd); "
        "os.chown('/state/.initialized',65532,65532)"
    )
    docker(
        [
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
        ]
    )


def write_config_volume(image: str, volume: str, config: bytes) -> None:
    program = (
        "import os,sys; "
        "raw=sys.stdin.buffer.read(1048577); "
        "assert 0<len(raw)<=1048576; "
        "path='/config/remote-runner.json'; "
        "fd=os.open(path,os.O_WRONLY|os.O_CREAT|os.O_EXCL,0o600); "
        "os.write(fd,raw); os.fsync(fd); os.close(fd); "
        "os.chown(path,65532,65532)"
    )
    docker(
        [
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
    )


def prove(image: str) -> dict[str, object]:
    suffix = secrets.token_hex(8)
    container = f"mgb-appliance-proof-{suffix}"
    config_volume = f"mgb-appliance-config-{suffix}"
    state_directory = Path(
        tempfile.mkdtemp(prefix=f"mgb-appliance-state-{suffix}-")
    ).resolve()
    state_directory.chmod(0o700)
    created = False
    volumes: list[str] = []
    try:
        metadata = exact_json(
            docker(["image", "inspect", image]), subject="image inspection"
        )
        if not isinstance(metadata, list) or len(metadata) != 1:
            raise ProofError("image inspection is invalid")
        image_config = metadata[0].get("Config")
        if not isinstance(image_config, dict) or (
            image_config.get("User") != "65532:65532"
            or image_config.get("Entrypoint")
            != ["/usr/local/bin/magic-glass-box-remote-runner"]
            or image_config.get("Cmd")
            != [
                "controller",
                "--config",
                "/etc/magic-glass-box/remote-runner.json",
            ]
        ):
            raise ProofError("controller image policy is invalid")

        docker(["volume", "create", config_volume])
        volumes.append(config_volume)
        initialize_state_directory(image, state_directory)
        docker(
            [
                "create",
                "--name",
                container,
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
                "0",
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
                f"type=volume,src={config_volume},dst=/etc/magic-glass-box,readonly",
                "--mount",
                f"type=bind,src={state_directory},dst={state_directory}",
                "--mount",
                "type=bind,src=/var/run/docker.sock,dst=/var/run/docker.sock",
                image,
            ]
        )
        created = True
        inspection = exact_json(
            docker(["container", "inspect", container]),
            subject="container inspection",
        )
        if not isinstance(inspection, list) or len(inspection) != 1:
            raise ProofError("container inspection is invalid")
        container_document = inspection[0]
        controller_id = container_document.get("Id")
        controller_image_id = container_document.get("Image")
        host_config = container_document.get("HostConfig")
        if (
            not isinstance(controller_id, str)
            or len(controller_id) != 64
            or not isinstance(controller_image_id, str)
            or not controller_image_id.startswith("sha256:")
            or not isinstance(host_config, dict)
            or host_config.get("ReadonlyRootfs") is not True
            or host_config.get("NetworkMode") != "none"
            or host_config.get("PidsLimit") != 128
            or host_config.get("Memory") != 536870912
        ):
            raise ProofError("controller runtime policy is invalid")
        state_identity = secrets.token_hex(32)
        write_config_volume(
            image,
            config_volume,
            appliance_config(
                controller_image_id=controller_image_id,
                state_identity=state_identity,
                state_directory=state_directory,
            ),
        )
        docker(["start", container])
        observed = exact_json(
            docker(
                [
                    "exec",
                    "--interactive",
                    "--user",
                    "65532:65532",
                    controller_id,
                    "/usr/local/bin/magic-glass-box-remote-runner",
                    "inspect",
                    "--config",
                    "/etc/magic-glass-box/remote-runner.json",
                ]
            ),
            subject="runner inspection",
        )
        if not isinstance(observed, dict) or observed.get("status") != "configured":
            raise ProofError("runner inspection is invalid")
        forced_user_engine = exact_json(
            docker(
                [
                    "exec",
                    "--interactive",
                    "--user",
                    "65532:65532",
                    controller_id,
                    "/usr/bin/docker",
                    "info",
                    "--format",
                    "{{json .}}",
                ]
            ),
            subject="forced-user Docker engine inspection",
        )
        if not isinstance(forced_user_engine, dict) or not forced_user_engine.get("ID"):
            raise ProofError("forced-user Docker engine inspection is invalid")
        deployment = exact_json(
            docker(
                [
                    "exec",
                    "--interactive",
                    controller_id,
                    "/usr/local/bin/magic-glass-box-remote-appliance",
                    "inspect",
                    "--config",
                    "/etc/magic-glass-box/remote-runner.json",
                    "--container-id",
                    controller_id,
                ]
            ),
            subject="appliance deployment inspection",
        )
        if not isinstance(deployment, dict):
            raise ProofError("appliance deployment inspection is invalid")
        if deployment["state_identity"] != state_identity:
            raise ProofError("runner state identity does not match")
        return {
            "controller_image_id": controller_image_id,
            "deployment_sha256": deployment["deployment_sha256"],
            "engine_mode": deployment["engine_mode"],
            "inspection_sha256": deployment["inspection_sha256"],
            "network": "none",
            "read_only_root": True,
            "runtime_user": "65532:65532",
            "status": "passed",
        }
    finally:
        if created:
            subprocess.run(  # noqa: S603 - exact proof-owned container only.
                [docker_executable(), "rm", "--force", container],
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
                check=False,
                timeout=30,
            )
        for volume in reversed(volumes):
            subprocess.run(  # noqa: S603 - exact proof-owned volumes only.
                [docker_executable(), "volume", "rm", volume],
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
                check=False,
                timeout=30,
            )
        if state_directory.exists():
            subprocess.run(  # noqa: S603 - exact proof-owned state only.
                [
                    docker_executable(),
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
                    "import os; os.unlink('/state/.initialized')",
                ],
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
                check=False,
                timeout=30,
            )
            state_directory.rmdir()


def main(argv: Sequence[str] | None = None) -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--image", default="magic-glass-box/remote-runner:m19b-dev")
    args = parser.parse_args(argv)
    try:
        result = prove(args.image)
    except ProofError as exc:
        print(f"remote runner appliance proof: {exc}", file=sys.stderr)
        return 2
    print(json.dumps(result, indent=2, sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
