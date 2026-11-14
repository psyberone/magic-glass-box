from __future__ import annotations

import importlib.util
import json
import sys
import unittest
from pathlib import Path

SCRIPT_PATH = (
    Path(__file__).resolve().parent.parent
    / "scripts"
    / "check_live_remote_appliance_execution.py"
)


def load_proof_module():
    spec = importlib.util.spec_from_file_location(
        "check_live_remote_appliance_execution", SCRIPT_PATH
    )
    if spec is None or spec.loader is None:
        raise RuntimeError("M19B appliance execution proof module could not be loaded")
    module = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = module
    spec.loader.exec_module(module)
    return module


class M19BApplianceExecutionProofTests(unittest.TestCase):
    def test_live_parser_requires_an_explicit_supported_engine_mode(self) -> None:
        proof = load_proof_module()
        args = proof.build_parser().parse_args(
            [
                "--repository",
                "/private/repository",
                "--proof-root",
                "/private/proof",
                "--proof-id",
                "proof-12345678",
                "--engine-mode",
                "rootless",
                "--confirmation",
                proof.CONFIRMATION,
            ]
        )

        self.assertEqual(args.engine_mode, "rootless")
        self.assertEqual(args.runner_account, "mgb-runner")

    def test_failure_inventory_is_bounded_to_safe_job_state(self) -> None:
        proof = load_proof_module()
        execution_id = "rex_" + "1" * 32
        document = [
            {
                "baseline_present": True,
                "documents": {
                    "runtime.json": {
                        "container_name": "mgb-" + "1" * 32,
                        "phase": "create_dispatched",
                    },
                    "source.json": {"bytes": 123, "sha256": "2" * 64},
                },
                "entries": [
                    "artifact-upload.tar.gz",
                    "runtime.json",
                    "source.json",
                    "workspace",
                ],
                "execution_id": execution_id,
                "workspace_entry_count": 399,
            }
        ]

        self.assertEqual(proof.validate_failure_inventory(document), document)
        for mutation in (
            [{**document[0], "entries": ["workspace/secret"]}],
            [{**document[0], "documents": {"job.json": {}}}],
            [{**document[0], "execution_id": "not-an-execution"}],
        ):
            with self.subTest(mutation=mutation), self.assertRaises(proof.ProofError):
                proof.validate_failure_inventory(mutation)

    def test_matrix_config_pins_five_recipes_and_host_visible_state(self) -> None:
        proof = load_proof_module()
        controller_image = "sha256:" + "1" * 64
        proof_image = "sha256:" + "2" * 64
        token = "3" * 64

        document = json.loads(
            proof.matrix_appliance_config(
                controller_image_id=controller_image,
                engine_mode="rootless",
                proof_image_id=proof_image,
                state_identity="4" * 64,
                state_directory="/srv/mgb/m19b4-proof",
                isolation_token=token,
            )
        )

        self.assertEqual(document["schema_version"], 2)
        self.assertEqual(document["state_directory"], "/srv/mgb/m19b4-proof")
        self.assertEqual(document["deployment"]["engine_mode"], "rootless")
        self.assertIs(document["deployment"]["accept_host_authority"], False)
        self.assertEqual(
            document["deployment"]["controller_image_id"], controller_image
        )
        self.assertEqual(
            set(document["recipes"]),
            {
                "cancel-proof",
                "isolation-check",
                "isolation-seed",
                "m15-proof",
                "timeout-proof",
            },
        )
        self.assertEqual(document["recipes"]["m15-proof"]["command"], ["prove"])
        self.assertEqual(document["recipes"]["cancel-proof"]["command"], ["cancel"])
        self.assertEqual(document["recipes"]["timeout-proof"]["timeout_seconds"], 10)
        self.assertTrue(
            all(
                recipe["max_artifact_bytes"] == 1024 * 1024
                for recipe in document["recipes"].values()
            )
        )
        self.assertEqual(
            document["recipes"]["isolation-seed"]["command"],
            ["isolation-seed", token],
        )
        self.assertEqual(
            document["recipes"]["isolation-check"]["command"],
            ["isolation-check", token],
        )
        self.assertTrue(
            all(
                recipe["image_id"] == proof_image
                for recipe in document["recipes"].values()
            )
        )

    def test_runner_identity_must_publish_each_exact_matrix_recipe(self) -> None:
        proof = load_proof_module()
        image_id = "sha256:" + "5" * 64
        identity = {
            "deployment": {},
            "recipes": [
                {
                    "image_id": image_id,
                    "recipe_id": name,
                    "recipe_sha256": str(index) * 64,
                }
                for index, name in enumerate(
                    (
                        "cancel-proof",
                        "isolation-check",
                        "isolation-seed",
                        "m15-proof",
                        "timeout-proof",
                    ),
                    start=1,
                )
            ],
            "repositories": ["magic-glass-box/magic-glass-box"],
            "schema_version": 2,
        }

        observed = proof.matrix_recipe_authorities(identity, expected_image_id=image_id)

        self.assertEqual(observed["m15-proof"], "4" * 64)
        with self.assertRaises(proof.ProofError):
            proof.matrix_recipe_authorities(
                {**identity, "recipes": identity["recipes"][:-1]},
                expected_image_id=image_id,
            )

    def test_job_inspection_requires_distinct_exact_state_mounts(self) -> None:
        proof = load_proof_module()
        execution_id = "rex_" + "6" * 32
        image_id = "sha256:" + "7" * 64
        state = "/srv/mgb/m19b4-proof"
        job = execution_id.removeprefix("rex_")
        document = {
            "Config": {
                "Env": [
                    "MGB_ARTIFACT_PATH=/mgb-artifacts.tar.gz",
                    "PYTHONDONTWRITEBYTECODE=1",
                ],
                "User": "65532:65532",
            },
            "HostConfig": {
                "CapAdd": None,
                "CapDrop": ["ALL"],
                "NetworkMode": "none",
                "Privileged": False,
                "ReadonlyRootfs": True,
                "SecurityOpt": ["no-new-privileges"],
            },
            "Id": "8" * 64,
            "Image": image_id,
            "Mounts": [
                {
                    "Destination": "/workspace",
                    "RW": False,
                    "Source": f"{state}/jobs/{execution_id}/workspace",
                    "Type": "bind",
                },
                {
                    "Destination": "/mgb-artifacts.tar.gz",
                    "RW": True,
                    "Source": f"{state}/jobs/{execution_id}/artifact-upload.tar.gz",
                    "Type": "bind",
                },
            ],
            "Name": f"/mgb-{job}",
        }

        observed = proof.inspect_job_container(
            document,
            execution_id=execution_id,
            state_directory=state,
            proof_image_id=image_id,
        )

        self.assertEqual(observed["container_id"], "8" * 64)
        self.assertEqual(len(observed["source_sha256"]), 2)
        for mutation in (
            {"Image": "sha256:" + "9" * 64},
            {"Mounts": [*document["Mounts"], {"Destination": "/var/run/docker.sock"}]},
            {
                "Mounts": [
                    {**document["Mounts"][0], "Source": "/srv/shared/workspace"},
                    document["Mounts"][1],
                ]
            },
            {"Config": {**document["Config"], "Env": ["OPENAI_API_KEY=secret"]}},
        ):
            with self.subTest(mutation=mutation), self.assertRaises(proof.ProofError):
                proof.inspect_job_container(
                    {**document, **mutation},
                    execution_id=execution_id,
                    state_directory=state,
                    proof_image_id=image_id,
                )


if __name__ == "__main__":
    unittest.main()
