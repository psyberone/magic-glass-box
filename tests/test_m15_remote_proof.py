from __future__ import annotations

import io
import json
import os
import signal
import subprocess
import sys
import tarfile
import tempfile
import time
import unittest
from errno import EACCES, EEXIST
from pathlib import Path
from unittest import mock

from docker import m15_remote_proof


def load_proof_module():
    return m15_remote_proof


class M15RemoteProofImageTests(unittest.TestCase):
    def test_forbidden_environment_is_detected_without_returning_values(self) -> None:
        proof = load_proof_module()

        self.assertEqual(
            proof.forbidden_environment(
                {
                    "HOME": "/tmp/home",  # noqa: S108 - inert test value.
                    "MGB_ARTIFACT_PATH": "/mgb-artifacts.tar.gz",
                    "OPENAI_API_KEY": "do-not-return-this",
                    "SSH_AUTH_SOCK": "/private/socket",
                }
            ),
            ("OPENAI_API_KEY", "SSH_AUTH_SOCK"),
        )

    def test_only_loopback_network_interface_is_accepted(self) -> None:
        proof = load_proof_module()
        loopback = (
            "Inter-|   Receive                              |  Transmit\n"
            " face |bytes packets errs drop fifo frame compressed multicast|"
            "bytes packets errs drop fifo colls carrier compressed\n"
            "    lo: 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0\n"
        )

        self.assertEqual(proof.network_interfaces(loopback), ("lo",))
        self.assertEqual(
            proof.network_interfaces(
                loopback + " tunl0: 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0\n"
            ),
            ("lo", "tunl0"),
        )
        with self.assertRaisesRegex(proof.ProofError, "network interface"):
            proof.network_interfaces(
                loopback + "  eth0: 1 1 0 0 0 0 0 0 1 1 0 0 0 0 0 0\n"
            )

    def test_network_routes_must_be_empty_or_loopback_only(self) -> None:
        proof = load_proof_module()
        ipv4 = (
            "Iface Destination Gateway Flags RefCnt Use Metric Mask MTU Window IRTT\n"
        )
        ipv6 = (
            "00000000000000000000000000000001 80 "
            "00000000000000000000000000000000 00 "
            "00000000000000000000000000000000 00000000 00000002 "
            "00000000 80200001 lo\n"
        )

        proof.assert_loopback_routes(ipv4, ipv6)
        with self.assertRaisesRegex(proof.ProofError, "network route"):
            proof.assert_loopback_routes(ipv4 + "eth0 00000000 0100000A\n", ipv6)

    def test_evidence_archive_is_deterministic_and_bounded(self) -> None:
        proof = load_proof_module()
        summary = {
            "boundary": {"network": "loopback-only", "workspace": "read-only"},
            "schema_version": 1,
            "status": "passed",
        }

        first = proof.evidence_archive(summary)
        second = proof.evidence_archive(summary)

        self.assertEqual(first, second)
        self.assertLessEqual(len(first), proof.MAX_EVIDENCE_BYTES)
        with tarfile.open(fileobj=io.BytesIO(first), mode="r:gz") as archive:
            members = archive.getmembers()
            self.assertEqual([member.name for member in members], ["m15-proof.json"])
            self.assertEqual(members[0].mtime, 0)
            extracted = archive.extractfile(members[0])
            self.assertIsNotNone(extracted)
            assert extracted is not None
            self.assertEqual(
                json.loads(extracted.read().decode("utf-8", "strict")), summary
            )

    def test_disposable_job_isolation_probe_detects_cross_job_state(self) -> None:
        proof = load_proof_module()
        token = "a" * 64
        boundary = {
            "docker_authority": "absent",
            "network_interfaces": ["lo"],
            "network_routes": "loopback-only",
            "root_filesystem": "read-only",
            "runtime_user": "non-root",
            "workspace": "read-only",
        }
        with (
            tempfile.TemporaryDirectory() as workspace_raw,
            tempfile.TemporaryDirectory() as first_scratch_raw,
            tempfile.TemporaryDirectory() as second_scratch_raw,
        ):
            workspace = Path(workspace_raw)
            first_scratch = Path(first_scratch_raw)
            second_scratch = Path(second_scratch_raw)
            (workspace / "source.txt").write_text("candidate\n", encoding="utf-8")

            seeded = proof.isolation_evidence(
                "seed",
                token,
                boundary=boundary,
                workspace=workspace,
                scratch=first_scratch,
            )
            isolated = proof.isolation_evidence(
                "check",
                token,
                boundary=boundary,
                workspace=workspace,
                scratch=second_scratch,
            )

            self.assertEqual(seeded["phase"], "seeded")
            self.assertEqual(isolated["phase"], "isolated")
            self.assertNotIn(token, json.dumps(seeded))
            archive = proof.evidence_archive(isolated, filename="m19b-isolation.json")
            with tarfile.open(fileobj=io.BytesIO(archive), mode="r:gz") as bundle:
                self.assertEqual(
                    [member.name for member in bundle.getmembers()],
                    ["m19b-isolation.json"],
                )

            (workspace / "leak.txt").write_text(token, encoding="ascii")
            with self.assertRaisesRegex(proof.ProofError, "candidate workspace"):
                proof.isolation_evidence(
                    "check",
                    token,
                    boundary=boundary,
                    workspace=workspace,
                    scratch=Path(second_scratch_raw),
                )

    def test_test_command_is_fixed_to_the_m15_slice(self) -> None:
        proof = load_proof_module()

        command = proof.test_command(Path("/workspace"))

        self.assertEqual(command[0], proof.sys.executable)
        self.assertEqual(command[1:3], ("-m", "unittest"))
        self.assertEqual(
            command[3:],
            (
                "tests.test_execution_operations",
                "tests.test_execution_provider",
                "tests.test_execution_provider_cli",
                "tests.test_remote_runner",
                "-v",
            ),
        )

    def test_unwritable_probe_rejects_collisions_but_accepts_permission_denial(
        self,
    ) -> None:
        proof = load_proof_module()
        directory = Path("/workspace")

        with (
            mock.patch.object(
                proof.os,
                "open",
                side_effect=FileExistsError(EEXIST, "already exists"),
            ),
            self.assertRaisesRegex(proof.ProofError, "probe failed"),
        ):
            proof._assert_unwritable(directory, ".probe")

        with mock.patch.object(
            proof.os,
            "open",
            side_effect=PermissionError(EACCES, "permission denied"),
        ):
            proof._assert_unwritable(directory, ".probe")

    def test_test_count_requires_one_unambiguous_nonzero_summary(self) -> None:
        proof = load_proof_module()

        self.assertEqual(
            proof.test_count_from_output("", "Ran 79 tests in 1.234s\n\nOK\n"),
            79,
        )
        for output in (
            "Ran 0 tests in 0.000s\n\nOK\n",
            "OK\n",
            "Ran 1 test in 0.001s\nRan 2 tests in 0.002s\n",
        ):
            with (
                self.subTest(output=output),
                self.assertRaisesRegex(proof.ProofError, "test count"),
            ):
                proof.test_count_from_output("", output)

    def test_test_process_output_is_bounded_while_it_is_drained(self) -> None:
        proof = load_proof_module()
        environment = {"PATH": os.defpath}
        command = [
            sys.executable,
            "-c",
            "import sys; print('out'); print('err', file=sys.stderr)",
        ]
        original_popen = proof.subprocess.Popen
        with mock.patch.object(
            proof.subprocess, "Popen", wraps=original_popen
        ) as invoked:
            returncode, stdout, stderr = proof._run_bounded_process(
                command,
                cwd=Path.cwd(),
                environment=environment,
                timeout=5,
                output_limit=64,
            )

        self.assertEqual(returncode, 0)
        self.assertEqual(stdout, b"out\n")
        self.assertEqual(stderr, b"err\n")
        self.assertEqual(invoked.call_args.args[0], command)
        self.assertEqual(invoked.call_args.kwargs["cwd"], Path.cwd())
        self.assertEqual(invoked.call_args.kwargs["env"], environment)
        self.assertIs(invoked.call_args.kwargs["stdin"], subprocess.DEVNULL)
        self.assertIs(invoked.call_args.kwargs["stdout"], subprocess.PIPE)
        self.assertIs(invoked.call_args.kwargs["stderr"], subprocess.PIPE)
        self.assertTrue(invoked.call_args.kwargs["start_new_session"])

        returncode, stdout, stderr = proof._run_bounded_process(
            [
                sys.executable,
                "-c",
                "import os; os.write(1, b'x' * 32); os.write(2, b'y' * 32)",
            ],
            cwd=Path.cwd(),
            environment=environment,
            timeout=5,
            output_limit=64,
        )
        self.assertEqual((returncode, len(stdout), len(stderr)), (0, 32, 32))

        returncode, stdout, stderr = proof._run_bounded_process(
            [sys.executable, "-c", "import os; os.write(1, b'x')"],
            cwd=Path.cwd(),
            environment=environment,
            timeout=0.5,
            output_limit=1,
        )
        self.assertEqual((returncode, stdout, stderr), (0, b"x", b""))

        with self.assertRaisesRegex(proof.ProofError, "output is oversized"):
            proof._run_bounded_process(
                [
                    sys.executable,
                    "-c",
                    "import os; os.write(1, b'x' * 40); os.write(2, b'y' * 40)",
                ],
                cwd=Path.cwd(),
                environment=environment,
                timeout=5,
                output_limit=64,
            )

    def test_test_process_rejects_invalid_bounds_and_stops_on_timeout(self) -> None:
        proof = load_proof_module()
        environment = {"PATH": os.defpath}

        invalid = (
            ([], 1, 1),
            ([sys.executable], 0, 1),
            ([sys.executable], -1, 1),
            ([sys.executable], 1, 0),
            ([sys.executable], 1, -1),
        )
        for command, timeout, output_limit in invalid:
            with (
                self.subTest(
                    command=command, timeout=timeout, output_limit=output_limit
                ),
                self.assertRaisesRegex(proof.ProofError, "request is invalid"),
            ):
                proof._run_bounded_process(
                    command,
                    cwd=Path.cwd(),
                    environment=environment,
                    timeout=timeout,
                    output_limit=output_limit,
                )

        started = time.monotonic()
        with self.assertRaises(subprocess.TimeoutExpired):
            proof._run_bounded_process(
                [sys.executable, "-c", "import time; time.sleep(10)"],
                cwd=Path.cwd(),
                environment=environment,
                timeout=0.05,
                output_limit=64,
            )
        self.assertLess(time.monotonic() - started, 2)

        started = time.monotonic()
        with self.assertRaises(subprocess.TimeoutExpired):
            proof._run_bounded_process(
                [
                    sys.executable,
                    "-c",
                    "import os, time; os.close(1); os.close(2); time.sleep(10)",
                ],
                cwd=Path.cwd(),
                environment=environment,
                timeout=0.05,
                output_limit=64,
            )
        self.assertLess(time.monotonic() - started, 2)

    def test_process_stop_escalates_only_when_needed(self) -> None:
        proof = load_proof_module()

        exited = mock.Mock(pid=100)
        exited.poll.return_value = 0
        with mock.patch.object(proof.os, "killpg") as killpg:
            proof._stop_process(exited)
        killpg.assert_called_once_with(100, signal.SIGKILL)
        exited.wait.assert_not_called()

        exited_without_group = mock.Mock(pid=106)
        exited_without_group.poll.return_value = 0
        with mock.patch.object(proof.os, "killpg", side_effect=OSError):
            proof._stop_process(exited_without_group)
        exited_without_group.wait.assert_not_called()

        cooperative = mock.Mock(pid=101)
        cooperative.poll.return_value = None
        with mock.patch.object(proof.os, "killpg") as killpg:
            proof._stop_process(cooperative)
        self.assertEqual(
            killpg.call_args_list,
            [
                mock.call(101, signal.SIGTERM),
                mock.call(101, signal.SIGKILL),
            ],
        )
        cooperative.wait.assert_called_once_with(timeout=proof.PROCESS_STOP_SECONDS)
        cooperative.terminate.assert_not_called()
        cooperative.kill.assert_not_called()

        fallback = mock.Mock(pid=102)
        fallback.poll.return_value = None
        fallback.terminate.side_effect = OSError
        with mock.patch.object(proof.os, "killpg", side_effect=OSError):
            proof._stop_process(fallback)
        fallback.terminate.assert_called_once_with()
        fallback.kill.assert_not_called()

        stubborn = mock.Mock(pid=103)
        stubborn.poll.return_value = None
        stubborn.wait.side_effect = [
            subprocess.TimeoutExpired("proof", proof.PROCESS_STOP_SECONDS),
            0,
        ]
        with mock.patch.object(proof.os, "killpg") as killpg:
            proof._stop_process(stubborn)
        self.assertEqual(
            killpg.call_args_list,
            [
                mock.call(103, signal.SIGTERM),
                mock.call(103, signal.SIGKILL),
            ],
        )
        self.assertEqual(
            stubborn.wait.call_args_list,
            [
                mock.call(timeout=proof.PROCESS_STOP_SECONDS),
                mock.call(timeout=proof.PROCESS_STOP_SECONDS),
            ],
        )

        ungrouped = mock.Mock(pid=104)
        ungrouped.poll.return_value = None
        ungrouped.wait.side_effect = [
            subprocess.TimeoutExpired("proof", proof.PROCESS_STOP_SECONDS),
            0,
        ]
        ungrouped.kill.side_effect = OSError
        with mock.patch.object(proof.os, "killpg", side_effect=OSError):
            proof._stop_process(ungrouped)
        ungrouped.terminate.assert_called_once_with()
        ungrouped.kill.assert_called_once_with()

        never_reaped = mock.Mock(pid=105)
        never_reaped.poll.return_value = None
        never_reaped.wait.side_effect = subprocess.TimeoutExpired(
            "proof", proof.PROCESS_STOP_SECONDS
        )
        with mock.patch.object(proof.os, "killpg"):
            proof._stop_process(never_reaped)
        self.assertEqual(
            never_reaped.wait.call_args_list,
            [
                mock.call(timeout=proof.PROCESS_STOP_SECONDS),
                mock.call(timeout=proof.PROCESS_STOP_SECONDS),
            ],
        )


if __name__ == "__main__":
    unittest.main()
