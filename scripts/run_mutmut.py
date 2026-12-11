#!/usr/bin/env python3
"""Run Mutmut with PyJWT's crypto module graph pinned in the parent process."""

from __future__ import annotations

import os
from pathlib import Path

MUTMUT_ONLY_ENV = "MGB_MUTMUT_ONLY"


def _pin_pyjwt_crypto() -> None:
    # Mutmut snapshots sys.modules, runs its covered-line pass, then unloads
    # everything imported by that pass before collecting test associations.
    # Re-importing cryptography's extension-backed class graph in the same
    # interpreter leaves PyJWT with incompatible HashAlgorithm identities.
    # Importing PyJWT first makes that graph part of Mutmut's baseline snapshot.
    import jwt

    _ = (jwt.PyJWK, jwt.PyJWT)


def _apply_only_mutate_scope() -> None:
    raw_scope = os.environ.get(MUTMUT_ONLY_ENV)
    if raw_scope is None:
        return
    paths = [item for item in raw_scope.split(os.pathsep) if item]
    if not paths:
        raise RuntimeError(f"{MUTMUT_ONLY_ENV} must name at least one Python file")
    for path in paths:
        candidate = Path(path)
        if (
            candidate.is_absolute()
            or ".." in candidate.parts
            or candidate.suffix != ".py"
            or not candidate.is_file()
        ):
            raise RuntimeError(
                f"{MUTMUT_ONLY_ENV} contains an invalid project-local Python file: "
                f"{path}"
            )
    from mutmut.configuration import config

    config().only_mutate = paths


def main() -> None:
    _pin_pyjwt_crypto()
    _apply_only_mutate_scope()
    from mutmut.__main__ import cli

    cli()


if __name__ == "__main__":
    main()
