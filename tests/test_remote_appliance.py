from __future__ import annotations

import contextlib
import hashlib
import io
import json
import os
import unittest
from dataclasses import replace
from pathlib import Path
from unittest.mock import patch

from magic_glass_box.domain import canonical_json
from magic_glass_box.execution_provider_cli import BoundedCommandResult
from magic_glass_box.remote_appliance import (
    RemoteApplianceError,
    RemoteRunnerDeployment,
    inspect_controller_deployment,
    ssh_forced_command,
)
from magic_glass_box.remote_appliance_cli import (
    MAX_INSPECTION_BYTES,
    LiveControllerInspector,
    _json,
)
from magic_glass_box.remote_appliance_cli import (
    build_parser as build_appliance_parser,
)
from magic_glass_box.remote_appliance_cli import main as remote_appliance_main
from magic_glass_box.remote_runner import (
    RemoteRecipe,
    RemoteRunnerConfig,
    RemoteRunnerError,
)

IMAGE_ID = "sha256:" + "6" * 64


class FakeCommandRunner:
    def __init__(self, responses: list[BoundedCommandResult]) -> None:
        self.responses = responses
        self.calls: list[tuple[list[str], dict[str, object]]] = []

    def run(self, command: list[str], **values: object) -> BoundedCommandResult:
        self.calls.append((command, values))
        return self.responses.pop(0)


def deployment(**changes: object) -> dict[str, object]:
    value: dict[str, object] = {
        "accept_host_authority": False,
        "controller_cpu_millis": 2000,
        "controller_image_id": IMAGE_ID,
        "controller_memory_bytes": 536870912,
        "controller_pids_limit": 128,
        "engine_mode": "rootless",
        "protocol_version": 1,
        "state_identity": "7" * 64,
    }
    value.update(changes)
    return value


class RemoteApplianceAuthorityTests(unittest.TestCase):
    def config(self) -> RemoteRunnerConfig:
        recipe = RemoteRecipe(
            recipe_id="quality",
            image_id="sha256:" + "5" * 64,
            command=("make", "quality"),
            timeout_seconds=300,
            stop_seconds=5,
            cpu_millis=1000,
            memory_bytes=268435456,
            pids_limit=64,
            max_artifact_bytes=1048576,
            max_artifacts=100,
        )
        return RemoteRunnerConfig(
            config_path=Path("/etc/magic-glass-box/remote-runner.json"),
            state_directory=Path("/var/lib/magic-glass-box"),
            docker_binary=Path("/usr/bin/docker"),
            git_binary=Path("/usr/bin/git"),
            repositories=frozenset({"proof/appliance"}),
            recipes={"quality": recipe},
            configuration_sha256="8" * 64,
            deployment=RemoteRunnerDeployment.from_mapping(deployment()),
        )

    def runner_inspection(
        self,
        authority: dict[str, object] | None = None,
        **deployment_changes: object,
    ) -> dict[str, object]:
        parsed = RemoteRunnerDeployment.from_mapping(authority or deployment())
        identity = parsed.identity(
            configuration_sha256="8" * 64,
            max_candidate_archive_bytes=67108864,
            supported_object_formats=["sha1", "sha256"],
        )
        identity.update(deployment_changes)
        return {
            "runner": {
                "deployment": identity,
                "recipes": [
                    {
                        "image_id": "sha256:" + "5" * 64,
                        "recipe_id": "quality",
                        "recipe_sha256": "4" * 64,
                    }
                ],
                "repositories": ["proof/appliance"],
                "schema_version": 2,
            },
            "status": "configured",
        }

    @staticmethod
    def container_inspection(**changes: object) -> dict[str, object]:
        value: dict[str, object] = {
            "Args": [
                "controller",
                "--config",
                "/etc/magic-glass-box/remote-runner.json",
            ],
            "Config": {
                "Cmd": [
                    "controller",
                    "--config",
                    "/etc/magic-glass-box/remote-runner.json",
                ],
                "Entrypoint": ["/usr/local/bin/magic-glass-box-remote-runner"],
                "Labels": {
                    "io.magicglassbox.component": "remote-runner-controller",
                    "io.magicglassbox.protocol-version": "1",
                    "io.magicglassbox.runner-config-version": "2",
                },
                "User": "65532:65532",
            },
            "HostConfig": {
                "CapAdd": None,
                "CapDrop": ["ALL"],
                "GroupAdd": ["988"],
                "LogConfig": {"Config": {}, "Type": "none"},
                "Memory": 536870912,
                "NanoCpus": 2000000000,
                "NetworkMode": "none",
                "PidsLimit": 128,
                "Privileged": False,
                "ReadonlyRootfs": True,
                "RestartPolicy": {"MaximumRetryCount": 0, "Name": "unless-stopped"},
                "SecurityOpt": ["no-new-privileges"],
            },
            "Id": "9" * 64,
            "Image": IMAGE_ID,
            "Mounts": [
                {
                    "Destination": "/etc/magic-glass-box",
                    "Name": "private-config",
                    "RW": False,
                    "Type": "volume",
                },
                {
                    "Destination": "/var/lib/magic-glass-box",
                    "RW": True,
                    "Source": "/var/lib/magic-glass-box",
                    "Type": "bind",
                },
                {
                    "Destination": "/var/run/docker.sock",
                    "RW": True,
                    "Source": "/run/user/65532/docker.sock",
                    "Type": "bind",
                },
            ],
            "Path": "/usr/local/bin/magic-glass-box-remote-runner",
            "State": {"Running": True},
        }
        value.update(changes)
        return value

    @staticmethod
    def rootless_engine() -> dict[str, object]:
        return {
            "Architecture": "arm64",
            "ID": "engine-identity",
            "OSType": "linux",
            "SecurityOptions": ["name=seccomp", "name=rootless"],
            "ServerVersion": "26.1.5",
        }

    def test_forced_command_pins_only_one_exact_controller(self) -> None:
        controller_id = "9" * 64
        self.assertEqual(
            ssh_forced_command(controller_id),
            "/usr/bin/docker --context default exec -i --user 65532:65532 "
            + controller_id
            + " /usr/local/bin/magic-glass-box-remote-runner invoke "
            "--config /etc/magic-glass-box/remote-runner.json",
        )
        self.assertEqual(
            ssh_forced_command(controller_id, engine_mode="rootless"),
            "/usr/bin/docker --context rootless exec -i --user 65532:65532 "
            + controller_id
            + " /usr/local/bin/magic-glass-box-remote-runner invoke "
            "--config /etc/magic-glass-box/remote-runner.json",
        )
        for invalid in ("mgb-controller", "9" * 63, "9" * 64 + " invoke", "A" * 64):
            with self.subTest(invalid=invalid), self.assertRaises(RemoteApplianceError):
                ssh_forced_command(invalid)
        with self.assertRaises(RemoteApplianceError):
            ssh_forced_command(controller_id, engine_mode="other")

    def test_inspection_binds_live_controller_engine_and_forced_command(self) -> None:
        runner = self.runner_inspection()
        observed = inspect_controller_deployment(
            self.container_inspection(),
            runner,
            self.rootless_engine(),
        )

        runner_payload = runner["runner"]
        assert isinstance(runner_payload, dict)
        runner_deployment = runner_payload["deployment"]
        assert isinstance(runner_deployment, dict)
        engine_identity = {
            "architecture": "arm64",
            "engine_id": "engine-identity",
            "os_type": "linux",
            "security_options": ["name=rootless", "name=seccomp"],
            "server_version": "26.1.5",
        }
        engine_sha256 = hashlib.sha256(
            canonical_json(engine_identity).encode("utf-8")
        ).hexdigest()
        unsigned = {
            "configuration_sha256": "8" * 64,
            "controller_id": "9" * 64,
            "controller_image_id": IMAGE_ID,
            "deployment_sha256": runner_deployment["deployment_sha256"],
            "engine_identity_sha256": engine_sha256,
            "engine_mode": "rootless",
            "forced_command": ssh_forced_command("9" * 64, engine_mode="rootless"),
            "protocol_version": 1,
            "schema_version": 1,
            "state_identity": "7" * 64,
        }
        self.assertEqual(
            observed,
            {
                **unsigned,
                "inspection_sha256": hashlib.sha256(
                    canonical_json(unsigned).encode("utf-8")
                ).hexdigest(),
            },
        )
        serialized = canonical_json(observed)
        self.assertNotIn("/run/user", serialized)
        self.assertNotIn("private-state", serialized)

    def test_inspection_fails_closed_for_substitution_or_unsafe_runtime(self) -> None:
        cases = (
            ({"Image": "sha256:" + "a" * 64}, {}, "image"),
            ({"Id": "short"}, {}, "identity"),
            ({"Id": 9}, {}, "identity"),
            ({"State": {"Running": False}}, {}, "running"),
            ({"HostConfig": {}}, {}, "runtime"),
            ({"Mounts": []}, {}, "mount"),
            ({}, {"SecurityOptions": ["name=seccomp"]}, "engine"),
        )
        for container_changes, engine_changes, message in cases:
            container = self.container_inspection(**container_changes)
            engine = self.rootless_engine()
            engine.update(engine_changes)
            with (
                self.subTest(message=message),
                self.assertRaisesRegex(RemoteApplianceError, message),
            ):
                inspect_controller_deployment(
                    container, self.runner_inspection(), engine
                )

    def test_inspection_enforces_each_image_and_runtime_policy_field(self) -> None:
        image_cases: tuple[tuple[str, object], ...] = (
            ("Path", "/bin/sh"),
            ("Args", ["controller"]),
        )
        for field, unsafe in image_cases:
            with self.subTest(field=field), self.assertRaises(RemoteApplianceError):
                inspect_controller_deployment(
                    self.container_inspection(**{field: unsafe}),
                    self.runner_inspection(),
                    self.rootless_engine(),
                )

        config_cases: tuple[tuple[str, object], ...] = (
            ("User", "0:0"),
            ("Entrypoint", ["/bin/sh"]),
            ("Cmd", ["controller"]),
        )
        for field, unsafe in config_cases:
            container = self.container_inspection()
            config = container["Config"]
            assert isinstance(config, dict)
            config[field] = unsafe
            with self.subTest(field=field), self.assertRaises(RemoteApplianceError):
                inspect_controller_deployment(
                    container, self.runner_inspection(), self.rootless_engine()
                )

        for label in (
            "io.magicglassbox.component",
            "io.magicglassbox.protocol-version",
            "io.magicglassbox.runner-config-version",
        ):
            container = self.container_inspection()
            config = container["Config"]
            assert isinstance(config, dict)
            labels = config["Labels"]
            assert isinstance(labels, dict)
            labels[label] = "drifted"
            with self.subTest(label=label), self.assertRaises(RemoteApplianceError):
                inspect_controller_deployment(
                    container, self.runner_inspection(), self.rootless_engine()
                )

        runtime_cases: tuple[tuple[str, object], ...] = (
            ("ReadonlyRootfs", False),
            ("NetworkMode", "bridge"),
            ("Privileged", True),
            ("CapAdd", ["SYS_ADMIN"]),
            ("CapDrop", []),
            ("SecurityOpt", []),
            ("SecurityOpt", "no-new-privileges"),
            ("PidsLimit", 129),
            ("Memory", 536870913),
            ("NanoCpus", 2000000001),
            ("RestartPolicy", {"MaximumRetryCount": 0, "Name": "no"}),
            ("LogConfig", {"Config": {}, "Type": "json-file"}),
            ("GroupAdd", []),
            ("GroupAdd", ["-1"]),
            ("GroupAdd", [0]),
            ("GroupAdd", ["0", "1"]),
        )
        for field, unsafe in runtime_cases:
            container = self.container_inspection()
            host = container["HostConfig"]
            assert isinstance(host, dict)
            host[field] = unsafe
            with self.subTest(field=field), self.assertRaises(RemoteApplianceError):
                inspect_controller_deployment(
                    container, self.runner_inspection(), self.rootless_engine()
                )

    def test_inspection_distinguishes_rootless_and_host_authority_deployments(
        self,
    ) -> None:
        authority = deployment(engine_mode="host_authority", accept_host_authority=True)
        container = self.container_inspection()
        host = container["HostConfig"]
        assert isinstance(host, dict)
        host["GroupAdd"] = ["0"]
        mounts = container["Mounts"]
        assert isinstance(mounts, list)
        mounts[2]["Source"] = "/var/run/docker.sock"
        engine = self.rootless_engine()
        engine["SecurityOptions"] = ["name=seccomp"]

        observed = inspect_controller_deployment(
            container,
            self.runner_inspection(authority),
            engine,
        )

        self.assertEqual(observed["engine_mode"], "host_authority")
        wrong_socket = self.container_inspection()
        wrong_host = wrong_socket["HostConfig"]
        assert isinstance(wrong_host, dict)
        wrong_host["GroupAdd"] = ["0"]
        with self.assertRaisesRegex(RemoteApplianceError, "mount policy"):
            inspect_controller_deployment(
                wrong_socket,
                self.runner_inspection(authority),
                engine,
            )
        for invalid_groups in ([], [0], ["0", "1"], "0"):
            rejected = self.container_inspection()
            rejected_host = rejected["HostConfig"]
            assert isinstance(rejected_host, dict)
            rejected_host["GroupAdd"] = invalid_groups
            rejected_mounts = rejected["Mounts"]
            assert isinstance(rejected_mounts, list)
            rejected_mounts[2]["Source"] = "/var/run/docker.sock"
            with (
                self.subTest(groups=invalid_groups),
                self.assertRaises(RemoteApplianceError),
            ):
                inspect_controller_deployment(
                    rejected,
                    self.runner_inspection(authority),
                    engine,
                )

    def test_inspection_rejects_malformed_runner_and_engine_evidence(self) -> None:
        runner_cases: list[tuple[dict[str, object], str]] = []
        bad_status = self.runner_inspection()
        bad_status["status"] = "running"
        runner_cases.append((bad_status, "runner inspection"))
        extra_runner = self.runner_inspection()
        extra_runner["runner"]["extra"] = True
        runner_cases.append((extra_runner, "runner inspection"))
        bad_schema = self.runner_inspection()
        bad_schema["runner"]["schema_version"] = True
        runner_cases.append((bad_schema, "runner inspection"))
        for field, value in (
            ("recipes", []),
            ("recipes", {"quality": {}}),
            ("repositories", []),
            ("repositories", {"proof/appliance": {}}),
            ("repositories", [1]),
            ("repositories", [""]),
            ("schema_version", 2.0),
        ):
            malformed_runner = self.runner_inspection()
            malformed_runner["runner"][field] = value
            runner_cases.append((malformed_runner, "runner inspection"))
        missing_deployment_field = self.runner_inspection()
        missing_deployment_field["runner"]["deployment"].pop("state_identity")
        runner_cases.append((missing_deployment_field, "deployment identity"))
        bad_digest_field = self.runner_inspection()
        bad_digest_field["runner"]["deployment"]["configuration_sha256"] = "bad"
        runner_cases.append((bad_digest_field, "deployment identity"))
        bad_authority = self.runner_inspection()
        bad_authority["runner"]["deployment"]["controller_cpu_millis"] = "two"
        runner_cases.append((bad_authority, "deployment identity"))
        bad_archive_limit = self.runner_inspection()
        bad_archive_limit["runner"]["deployment"]["max_candidate_archive_bytes"] = 1
        runner_cases.append((bad_archive_limit, "deployment identity"))
        bad_digest = self.runner_inspection()
        bad_digest["runner"]["deployment"]["deployment_sha256"] = "0" * 64
        runner_cases.append((bad_digest, "digest"))
        for runner, message in runner_cases:
            with (
                self.subTest(runner=message),
                self.assertRaisesRegex(RemoteApplianceError, message),
            ):
                inspect_controller_deployment(
                    self.container_inspection(), runner, self.rootless_engine()
                )

        for engine, message in (
            ({"SecurityOptions": []}, "engine inspection"),
            (
                {
                    **self.rootless_engine(),
                    "SecurityOptions": [False],
                },
                "engine inspection",
            ),
            (
                {
                    **self.rootless_engine(),
                    "ServerVersion": "",
                },
                "engine inspection",
            ),
            (
                {
                    **self.rootless_engine(),
                    "Architecture": 64,
                },
                "engine inspection",
            ),
            (
                {
                    **self.rootless_engine(),
                    "SecurityOptions": [""],
                },
                "engine inspection",
            ),
        ):
            with (
                self.subTest(engine=message),
                self.assertRaisesRegex(RemoteApplianceError, message),
            ):
                inspect_controller_deployment(
                    self.container_inspection(), self.runner_inspection(), engine
                )

    def test_inspection_rejects_image_and_mount_policy_drift(self) -> None:
        baseline_mounts = self.container_inspection()["Mounts"]
        assert isinstance(baseline_mounts, list)
        wrong_type = json.loads(json.dumps(baseline_mounts))
        wrong_type[0]["Type"] = "bind"
        unnamed = json.loads(json.dumps(baseline_mounts))
        unnamed[0]["Name"] = ""
        state_volume = json.loads(json.dumps(baseline_mounts))
        state_volume[1]["Type"] = "volume"
        state_volume[1]["Name"] = "private-state"
        mismatched_state = json.loads(json.dumps(baseline_mounts))
        mismatched_state[1]["Source"] = "/srv/other-state"
        relative_engine = json.loads(json.dumps(baseline_mounts))
        relative_engine[2]["Source"] = "relative.sock"
        rootful_engine = json.loads(json.dumps(baseline_mounts))
        rootful_engine[2]["Source"] = "/var/run/docker.sock"
        duplicate = json.loads(json.dumps(baseline_mounts))
        duplicate[1]["Destination"] = duplicate[0]["Destination"]
        wrong_access = json.loads(json.dumps(baseline_mounts))
        wrong_access[1]["RW"] = False
        writable_config = json.loads(json.dumps(baseline_mounts))
        writable_config[0]["RW"] = True
        socket_volume = json.loads(json.dumps(baseline_mounts))
        socket_volume[2]["Type"] = "volume"
        numeric_name = json.loads(json.dumps(baseline_mounts))
        numeric_name[0]["Name"] = 1
        cases = (
            (self.container_inspection(Path="/bin/sh"), "image policy"),
            (self.container_inspection(Mounts=wrong_type), "mount policy"),
            (self.container_inspection(Mounts=unnamed), "mount policy"),
            (self.container_inspection(Mounts=state_volume), "mount policy"),
            (self.container_inspection(Mounts=mismatched_state), "mount policy"),
            (self.container_inspection(Mounts=relative_engine), "mount policy"),
            (self.container_inspection(Mounts=rootful_engine), "mount policy"),
            (self.container_inspection(Mounts=duplicate), "mount policy"),
            (self.container_inspection(Mounts=wrong_access), "mount policy"),
            (self.container_inspection(Mounts=writable_config), "mount policy"),
            (self.container_inspection(Mounts=socket_volume), "mount policy"),
            (self.container_inspection(Mounts=numeric_name), "mount policy"),
            (self.container_inspection(Mounts=tuple(baseline_mounts)), "mount policy"),
            (self.container_inspection(Mounts=[*baseline_mounts, {}]), "mount policy"),
        )
        for container, message in cases:
            with (
                self.subTest(message=message),
                self.assertRaisesRegex(RemoteApplianceError, message),
            ):
                inspect_controller_deployment(
                    container, self.runner_inspection(), self.rootless_engine()
                )

    def test_inspection_binds_the_configured_host_visible_state_path(self) -> None:
        state_directory = "/srv/mgb/private-state"
        container = self.container_inspection()
        mounts = container["Mounts"]
        assert isinstance(mounts, list)
        mounts[1]["Destination"] = state_directory
        mounts[1]["Source"] = state_directory

        observed = inspect_controller_deployment(
            container,
            self.runner_inspection(),
            self.rootless_engine(),
            state_directory=state_directory,
        )

        self.assertEqual(observed["controller_id"], "9" * 64)
        for invalid in (
            "/srv/mgb/other",
            "relative/state",
            "/",
            "/srv/mgb/../private-state",
        ):
            with (
                self.subTest(invalid=invalid),
                self.assertRaisesRegex(RemoteApplianceError, "mount policy"),
            ):
                inspect_controller_deployment(
                    container,
                    self.runner_inspection(),
                    self.rootless_engine(),
                    state_directory=invalid,
                )

    def test_live_inspector_uses_only_fixed_read_operations(self) -> None:
        container = self.container_inspection()
        runner = FakeCommandRunner(
            [
                BoundedCommandResult(
                    returncode=0,
                    stdout=json.dumps([container]).encode(),
                    stderr=b"",
                ),
                BoundedCommandResult(
                    returncode=0,
                    stdout=json.dumps(self.rootless_engine()).encode(),
                    stderr=b"",
                ),
            ]
        )

        observed = LiveControllerInspector(self.config(), runner=runner).inspect(
            "9" * 64
        )

        self.assertEqual(observed["controller_id"], "9" * 64)
        self.assertEqual(
            [call[0][1:] for call in runner.calls],
            [
                ["container", "inspect", "9" * 64],
                ["info", "--format", "{{json .}}"],
            ],
        )
        for _, values in runner.calls:
            self.assertEqual(
                values,
                {
                    "environment": {
                        "DOCKER_CONFIG": "/var/lib/magic-glass-box",
                        "HOME": "/var/lib/magic-glass-box",
                        "LANG": "C",
                        "LC_ALL": "C",
                        "PATH": os.defpath,
                    },
                    "input_bytes": b"",
                    "stderr_limit": MAX_INSPECTION_BYTES,
                    "stdout_limit": MAX_INSPECTION_BYTES,
                    "timeout": 30.0,
                },
            )
        self.assertEqual(runner.calls[0][0][0], "/usr/bin/docker")

    def test_live_inspector_refuses_missing_and_substituted_controllers(self) -> None:
        cases = (
            ([], "inspection"),
            ([self.container_inspection(Id="a" * 64)], "substitution"),
        )
        for response, message in cases:
            runner = FakeCommandRunner(
                [
                    BoundedCommandResult(
                        returncode=0,
                        stdout=json.dumps(response).encode(),
                        stderr=b"",
                    )
                ]
            )
            with (
                self.subTest(message=message),
                self.assertRaisesRegex(RemoteApplianceError, message),
            ):
                LiveControllerInspector(self.config(), runner=runner).inspect("9" * 64)

    def test_live_inspector_rejects_invalid_configuration_transport_and_json(
        self,
    ) -> None:
        with self.assertRaisesRegex(RemoteApplianceError, "configuration"):
            LiveControllerInspector(replace(self.config(), deployment=None))
        with self.assertRaisesRegex(RemoteApplianceError, "configuration"):
            LiveControllerInspector({})  # type: ignore[arg-type]
        inspector = LiveControllerInspector(
            self.config(),
            runner=FakeCommandRunner(
                [BoundedCommandResult(returncode=1, stdout=b"", stderr=b"denied")]
            ),
        )
        with self.assertRaisesRegex(RemoteApplianceError, "identity"):
            inspector.inspect("named-controller")
        with self.assertRaisesRegex(RemoteApplianceError, "inspection failed"):
            inspector.inspect("9" * 64)

        malformed = LiveControllerInspector(
            self.config(),
            runner=FakeCommandRunner(
                [BoundedCommandResult(returncode=0, stdout=b"not-json", stderr=b"")]
            ),
        )
        with self.assertRaisesRegex(RemoteApplianceError, "inspection is invalid"):
            malformed.inspect("9" * 64)

        for raw in (
            b"",
            b"x" * (MAX_INSPECTION_BYTES + 1),
            b'"\xff"',
        ):
            with (
                self.subTest(raw_length=len(raw)),
                self.assertRaises(RemoteApplianceError),
            ):
                _json(raw, subject="bounded JSON")
        maximum = b'"' + b"x" * (MAX_INSPECTION_BYTES - 2) + b'"'
        self.assertEqual(len(maximum), MAX_INSPECTION_BYTES)
        self.assertEqual(len(_json(maximum, subject="bounded JSON")), len(maximum) - 2)

    def test_appliance_cli_is_bounded_and_reports_only_generic_failures(self) -> None:
        parser = build_appliance_parser()
        self.assertEqual(parser.prog, "magic-glass-box-remote-appliance")
        self.assertIn("non-secret deployment identity", parser.format_help())
        parsed = parser.parse_args(
            [
                "inspect",
                "--config",
                "/private/config.json",
                "--container-id",
                "9" * 64,
            ]
        )
        self.assertEqual(parsed.command, "inspect")
        self.assertEqual(parsed.config, Path("/private/config.json"))
        with contextlib.redirect_stderr(io.StringIO()):
            with self.assertRaises(SystemExit):
                parser.parse_args([])
            with self.assertRaises(SystemExit):
                parser.parse_args(["inspect"])
        defaults = parser.parse_args(["inspect", "--container-id", "9" * 64])
        self.assertIsInstance(defaults.config, Path)
        expected = {"schema_version": 1, "inspection_sha256": "3" * 64}
        stdout = io.StringIO()
        with (
            patch(
                "magic_glass_box.remote_appliance_cli.load_remote_config",
                return_value=self.config(),
            ) as loaded,
            patch.object(
                LiveControllerInspector, "inspect", return_value=expected
            ) as inspected,
            contextlib.redirect_stdout(stdout),
        ):
            result = remote_appliance_main(
                [
                    "inspect",
                    "--config",
                    "/private/config.json",
                    "--container-id",
                    "9" * 64,
                ]
            )
        self.assertEqual(result, 0)
        self.assertEqual(json.loads(stdout.getvalue()), expected)
        loaded.assert_called_once_with(Path("/private/config.json"))
        inspected.assert_called_once_with("9" * 64)

        for error, expected_message in (
            (RemoteRunnerError("private detail"), "inspection failed"),
            (OSError("private detail"), "operation failed"),
        ):
            stderr = io.StringIO()
            with (
                self.subTest(error=type(error).__name__),
                patch(
                    "magic_glass_box.remote_appliance_cli.load_remote_config",
                    side_effect=error,
                ),
                contextlib.redirect_stderr(stderr),
            ):
                result = remote_appliance_main(["inspect", "--container-id", "9" * 64])
            self.assertEqual(result, 2)
            self.assertEqual(
                stderr.getvalue(),
                f"magic-glass-box-remote-appliance: {expected_message}\n",
            )
            self.assertNotIn("private detail", stderr.getvalue())

    def test_rootless_and_explicit_host_authority_modes_are_distinct(self) -> None:
        rootless = RemoteRunnerDeployment.from_mapping(deployment())
        self.assertEqual(rootless.engine_mode, "rootless")
        self.assertIs(rootless.host_authority_accepted, False)

        host = RemoteRunnerDeployment.from_mapping(
            deployment(engine_mode="host_authority", accept_host_authority=True)
        )
        self.assertEqual(host.engine_mode, "host_authority")
        self.assertIs(host.host_authority_accepted, True)

        for changes in (
            {"engine_mode": "host_authority"},
            {"accept_host_authority": True},
        ):
            with (
                self.subTest(changes=changes),
                self.assertRaisesRegex(RemoteApplianceError, "acceptance"),
            ):
                RemoteRunnerDeployment.from_mapping(deployment(**changes))

    def test_deployment_rejects_shape_identity_type_and_protocol_errors(self) -> None:
        missing = deployment()
        missing.pop("state_identity")
        cases = (
            missing,
            deployment(extra=True),
            deployment(controller_image_id="controller:latest"),
            deployment(state_identity="state-volume"),
            deployment(engine_mode="unregistered"),
            deployment(engine_mode=[]),
            deployment(accept_host_authority=1),
            deployment(protocol_version=True),
            deployment(protocol_version=1.0),
            deployment(protocol_version=2),
        )
        for value in cases:
            with self.subTest(value=value), self.assertRaises(RemoteApplianceError):
                RemoteRunnerDeployment.from_mapping(value)

    def test_controller_limits_reject_booleans_and_out_of_range_values(self) -> None:
        cases = (
            ("controller_cpu_millis", True),
            ("controller_cpu_millis", 99),
            ("controller_cpu_millis", 64001),
            ("controller_memory_bytes", 67108863),
            ("controller_memory_bytes", 68719476737),
            ("controller_pids_limit", 15),
            ("controller_pids_limit", 4097),
        )
        for field, value in cases:
            with (
                self.subTest(field=field, value=value),
                self.assertRaises(RemoteApplianceError),
            ):
                RemoteRunnerDeployment.from_mapping(deployment(**{field: value}))

    def test_controller_limit_endpoints_are_inclusive(self) -> None:
        for changes in (
            {
                "controller_cpu_millis": 100,
                "controller_memory_bytes": 67108864,
                "controller_pids_limit": 16,
            },
            {
                "controller_cpu_millis": 64000,
                "controller_memory_bytes": 68719476736,
                "controller_pids_limit": 4096,
            },
        ):
            with self.subTest(changes=changes):
                observed = RemoteRunnerDeployment.from_mapping(deployment(**changes))
                self.assertEqual(
                    observed.controller_cpu_millis, changes["controller_cpu_millis"]
                )
                self.assertEqual(
                    observed.controller_memory_bytes, changes["controller_memory_bytes"]
                )
                self.assertEqual(
                    observed.controller_pids_limit, changes["controller_pids_limit"]
                )

    def test_identity_is_complete_digest_bound_and_deterministic(self) -> None:
        parsed = RemoteRunnerDeployment.from_mapping(deployment())
        identity = parsed.identity(
            configuration_sha256="8" * 64,
            max_candidate_archive_bytes=67108864,
            supported_object_formats=["sha1", "sha256"],
        )

        self.assertEqual(
            identity,
            {
                "configuration_sha256": "8" * 64,
                "controller_cpu_millis": 2000,
                "controller_image_id": IMAGE_ID,
                "controller_memory_bytes": 536870912,
                "controller_pids_limit": 128,
                "deployment_sha256": identity["deployment_sha256"],
                "engine_mode": "rootless",
                "host_authority_accepted": False,
                "max_candidate_archive_bytes": 67108864,
                "protocol_version": 1,
                "state_identity": "7" * 64,
                "supported_object_formats": ["sha1", "sha256"],
            },
        )
        unsigned = dict(identity)
        digest = unsigned.pop("deployment_sha256")
        self.assertEqual(
            digest,
            hashlib.sha256(canonical_json(unsigned).encode("utf-8")).hexdigest(),
        )
        self.assertEqual(
            identity,
            parsed.identity(
                configuration_sha256="8" * 64,
                max_candidate_archive_bytes=67108864,
                supported_object_formats=["sha1", "sha256"],
            ),
        )


if __name__ == "__main__":
    unittest.main()
