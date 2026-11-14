from __future__ import annotations

import hashlib
import unittest

from magic_glass_box.domain import canonical_json
from magic_glass_box.remote_appliance import (
    RemoteApplianceError,
    RemoteRunnerDeployment,
)

IMAGE_ID = "sha256:" + "6" * 64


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
