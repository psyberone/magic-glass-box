from __future__ import annotations

import importlib.util
import json
import sys
import unittest
from pathlib import Path

SCRIPT_PATH = (
    Path(__file__).resolve().parent.parent
    / "scripts"
    / "check_live_remote_appliance_ssh.py"
)


def load_proof_module():
    spec = importlib.util.spec_from_file_location(
        "check_live_remote_appliance_ssh", SCRIPT_PATH
    )
    if spec is None or spec.loader is None:
        raise RuntimeError("M19B forced-SSH proof module could not be loaded")
    module = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = module
    spec.loader.exec_module(module)
    return module


class M19BForcedSSHProofTests(unittest.TestCase):
    def test_resolved_ssh_target_is_exact_and_discards_admin_proxy(self) -> None:
        proof = load_proof_module()
        raw = b"user mike\nhostname 192.0.2.10\nport 2222\ncanonicalizehostname false\n"

        self.assertEqual(
            proof.parse_ssh_configuration(raw),
            proof.SSHTarget(hostname="192.0.2.10", user="mike", port=2222),
        )
        self.assertEqual(
            proof.parse_ssh_configuration(
                raw + b"proxycommand /trusted/forge-wake %h %p\n"
            ),
            proof.SSHTarget(hostname="192.0.2.10", user="mike", port=2222),
        )

        for invalid in (
            raw + b"hostname 192.0.2.11\n",
            b"user mike\nhostname host\nport 0\n",
            b"user root\nhostname host\nport 22\n",
            b"user root\nhostname host;touch /tmp/x\nport 22\n",
        ):
            with self.subTest(invalid=invalid), self.assertRaises(proof.ProofError):
                proof.parse_ssh_configuration(invalid)

    def test_forced_key_entry_is_restricted_expiring_and_literal(self) -> None:
        proof = load_proof_module()
        public_key = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAITest proof@example"
        command = (
            "/usr/bin/docker exec -i --user 65532:65532 "
            + "9" * 64
            + " /usr/local/bin/magic-glass-box-remote-runner invoke "
            "--config /etc/magic-glass-box/remote-runner.json"
        )

        self.assertEqual(
            proof.forced_key_entry(
                public_key,
                forced_command=command,
                marker="mgb-m19b3-proof-12345678",
                expiry="20261115060000Z",
            ),
            'restrict,expiry-time="20261115060000Z",command="'
            + command
            + '" ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAITest '
            "mgb-m19b3-proof-12345678\n",
        )

        for invalid_command in (command + '"', command + "\n/bin/sh"):
            with (
                self.subTest(command=invalid_command),
                self.assertRaises(proof.ProofError),
            ):
                proof.forced_key_entry(
                    public_key,
                    forced_command=invalid_command,
                    marker="mgb-m19b3-proof-12345678",
                    expiry="20261115060000Z",
                )

    def test_dedicated_client_uses_only_the_ephemeral_identity_and_known_host(
        self,
    ) -> None:
        proof = load_proof_module()

        observed = proof.dedicated_ssh_command(
            ssh_binary=Path("/usr/bin/ssh"),
            target=proof.SSHTarget(hostname="192.0.2.10", user="mike", port=2222),
            identity_file=Path("/private/proof/id_ed25519"),
            known_hosts_file=Path("/private/proof/known_hosts"),
            caller_command="touch /tmp/mgb-original-command-must-not-run",
        )

        self.assertEqual(
            observed,
            [
                "/usr/bin/ssh",
                "-F",
                "/dev/null",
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
                'UserKnownHostsFile="/private/proof/known_hosts"',
                "-o",
                'GlobalKnownHostsFile="/dev/null"',
                "-i",
                "/private/proof/id_ed25519",
                "-p",
                "2222",
                "mike@192.0.2.10",
                "touch /tmp/mgb-original-command-must-not-run",
            ],
        )

    def test_appliance_config_and_probe_are_bounded_declared_authority(self) -> None:
        proof = load_proof_module()
        image_id = "sha256:" + "6" * 64
        state_identity = "7" * 64

        config = json.loads(
            proof.appliance_config(
                controller_image_id=image_id,
                state_identity=state_identity,
                socket_group=992,
                state_directory="/srv/mgb/proof-12345678",
            )
        )

        self.assertEqual(config["schema_version"], 2)
        self.assertEqual(
            config["deployment"],
            {
                "accept_host_authority": True,
                "controller_cpu_millis": 2000,
                "controller_image_id": image_id,
                "controller_memory_bytes": 536870912,
                "controller_pids_limit": 128,
                "engine_mode": "host_authority",
                "protocol_version": 1,
                "state_identity": state_identity,
            },
        )
        self.assertEqual(config["repositories"], ["proof/appliance"])
        self.assertEqual(config["state_directory"], "/srv/mgb/proof-12345678")
        self.assertNotIn("socket_group", config)

        runner_identity = {
            "recipes": [
                {
                    "image_id": "sha256:" + "5" * 64,
                    "recipe_id": "quality",
                    "recipe_sha256": "4" * 64,
                }
            ],
            "repositories": ["proof/appliance"],
        }
        request = json.loads(
            proof.forced_probe_request(
                runner_identity,
                deadline="2026-11-15T06:00:00.000000+00:00",
            )
        )

        self.assertEqual(request["action"], "inspect")
        self.assertIsNone(request["candidate_archive"])
        self.assertEqual(request["deadline"], "2026-11-15T06:00:00.000000+00:00")
        self.assertEqual(request["execution_id"], "rex_" + "9" * 32)
        self.assertEqual(request["job"]["repository"], "proof/appliance")
        self.assertEqual(request["job"]["recipe_sha256"], "4" * 64)
        self.assertEqual(request["job"]["image_id"], "sha256:" + "5" * 64)

        for invalid in (
            {},
            {**runner_identity, "recipes": []},
            {
                **runner_identity,
                "recipes": [
                    {
                        **runner_identity["recipes"][0],
                        "recipe_sha256": "bad",
                    }
                ],
            },
        ):
            with self.subTest(invalid=invalid), self.assertRaises(proof.ProofError):
                proof.forced_probe_request(
                    invalid,
                    deadline="2026-11-15T06:00:00.000000+00:00",
                )

    def test_remote_names_commands_and_key_cleanup_are_exactly_scoped(self) -> None:
        proof = load_proof_module()
        names = proof.remote_names("proof-12345678")
        self.assertEqual(names.container, "mgb-m19b3-proof-12345678")
        self.assertEqual(names.config_volume, names.container + "-config")
        self.assertEqual(names.state_directory_leaf, names.container + "-state")
        with self.assertRaises(proof.ProofError):
            proof.remote_names("../../escape")

        command = proof._create_controller_arguments(
            names=names,
            image="magic-glass-box/remote-runner:m19b-dev",
            socket_group=992,
            state_directory="/srv/mgb/proof-12345678",
        )
        self.assertEqual(
            command[:4], ["/usr/bin/docker", "create", "--name", names.container]
        )
        self.assertEqual(command[command.index("--group-add") + 1], "992")
        self.assertIn(
            "type=bind,src=/var/run/docker.sock,dst=/var/run/docker.sock",
            command,
        )
        self.assertIn(
            "type=bind,src=/srv/mgb/proof-12345678,dst=/srv/mgb/proof-12345678",
            command,
        )
        self.assertNotIn("exec", command)

        class RecordingAdmin:
            def __init__(self) -> None:
                self.calls: list[tuple[list[str], dict[str, object]]] = []

            def run(self, arguments, **kwargs):
                self.calls.append((list(arguments), kwargs))
                return None

        admin = RecordingAdmin()
        proof._install_key(admin, names, b"restricted key\n")
        proof._remove_key(admin, names)
        self.assertEqual(len(admin.calls), 2)
        install_script = admin.calls[0][0][-1]
        remove_script = admin.calls[1][0][-1]
        self.assertIn(names.backup, install_script)
        self.assertIn("test ! -e", install_script)
        self.assertEqual(admin.calls[0][1]["input_bytes"], b"restricted key\n")
        self.assertIn(names.marker, remove_script)
        self.assertIn("count", remove_script)
        self.assertIn("cmp -s", remove_script)


if __name__ == "__main__":
    unittest.main()
