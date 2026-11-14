from __future__ import annotations

import argparse
import json
import os
import sys
from collections.abc import Mapping, Sequence
from pathlib import Path
from typing import Protocol

from .domain import canonical_json
from .execution_provider_cli import BoundedCommandResult, BoundedCommandRunner
from .remote_appliance import (
    CONTAINER_ID_RE,
    RemoteApplianceError,
    inspect_controller_deployment,
)
from .remote_runner import (
    RemoteRunnerConfig,
    RemoteRunnerError,
    default_config_path,
    load_remote_config,
)

MAX_INSPECTION_BYTES = 1024 * 1024


class CommandRunner(Protocol):
    def run(
        self,
        command: list[str],
        *,
        input_bytes: bytes,
        timeout: float,
        stdout_limit: int,
        environment: dict[str, str],
        stderr_limit: int = MAX_INSPECTION_BYTES,
    ) -> BoundedCommandResult: ...


def _json(raw: bytes, *, subject: str) -> object:
    if not raw or len(raw) > MAX_INSPECTION_BYTES:
        raise RemoteApplianceError(f"{subject} is invalid")
    try:
        return json.loads(raw.decode("utf-8", errors="strict"))
    except (UnicodeDecodeError, json.JSONDecodeError, RecursionError) as exc:
        raise RemoteApplianceError(f"{subject} is invalid") from exc


class LiveControllerInspector:
    def __init__(
        self,
        config: RemoteRunnerConfig,
        *,
        runner: CommandRunner | None = None,
    ) -> None:
        if not isinstance(config, RemoteRunnerConfig) or config.deployment is None:
            raise RemoteApplianceError("appliance configuration is required")
        self.config = config
        self.runner = runner or BoundedCommandRunner()

    def _run(self, arguments: Sequence[str]) -> object:
        environment = {
            "DOCKER_CONFIG": str(self.config.state_directory),
            "HOME": str(self.config.state_directory),
            "LANG": "C",
            "LC_ALL": "C",
            "PATH": os.defpath,
        }
        result = self.runner.run(
            [str(self.config.docker_binary), *arguments],
            input_bytes=b"",
            timeout=30.0,
            stdout_limit=MAX_INSPECTION_BYTES,
            stderr_limit=MAX_INSPECTION_BYTES,
            environment=environment,
        )
        if result.returncode != 0:
            raise RemoteApplianceError("Docker deployment inspection failed")
        return _json(result.stdout, subject="Docker deployment inspection")

    def inspect(self, controller_id: object) -> dict[str, object]:
        if (
            not isinstance(controller_id, str)
            or CONTAINER_ID_RE.fullmatch(controller_id) is None
        ):
            raise RemoteApplianceError("controller identity is invalid")
        raw_container = self._run(("container", "inspect", controller_id))
        if not isinstance(raw_container, list) or len(raw_container) != 1:
            raise RemoteApplianceError("controller inspection is invalid")
        container = raw_container[0]
        if not isinstance(container, Mapping) or container.get("Id") != controller_id:
            raise RemoteApplianceError("controller substitution was detected")
        engine = self._run(("info", "--format", "{{json .}}"))
        return inspect_controller_deployment(
            dict(container),
            {"runner": self.config.identity(), "status": "configured"},
            engine,
            state_directory=str(self.config.state_directory),
        )


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="magic-glass-box-remote-appliance",
        description="Inspect one exact remote-runner controller deployment.",
    )
    commands = parser.add_subparsers(dest="command", required=True)
    inspect = commands.add_parser(
        "inspect", help="Verify and print one non-secret deployment identity"
    )
    inspect.add_argument("--config", type=Path, default=default_config_path())
    inspect.add_argument("--container-id", required=True)
    return parser


def main(argv: Sequence[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    try:
        result = LiveControllerInspector(load_remote_config(args.config)).inspect(
            args.container_id
        )
    except (RemoteApplianceError, RemoteRunnerError):
        print("magic-glass-box-remote-appliance: inspection failed", file=sys.stderr)
        return 2
    except OSError:
        print("magic-glass-box-remote-appliance: operation failed", file=sys.stderr)
        return 2
    print(canonical_json(result))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
