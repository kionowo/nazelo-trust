"""Shared test configuration for nazelo-trust.

This package is the COMPOSITION of three engines, and most of what it asserts
needs all three present: the naZelo sandbox (a Python package), the PimaTika
CLI and the Litatoli binary (both Rust), plus a signing key to seal with.

On a developer machine they are all built and the suite runs whole. Anywhere
else they are absent, every test that needs one skips, and the run reports
green while proving nothing about the composition — which is the thing this
package IS.

``NAZELO_TRUST_REQUIRE_COMPOSITION_COVERAGE=1`` turns that silence into a hard
error at collection: where the coverage is expected, a missing engine is a
broken environment, not an excuse to skip.

The signing key is no longer one of those prerequisites: the examples are
signed with a key this repository publishes, and this module installs it. See
``_EXAMPLE_KEYS`` below.
"""

from __future__ import annotations

import pytest

import os
import shutil
from pathlib import Path


def _first_existing(*candidates) -> str | None:
    for candidate in candidates:
        if candidate and Path(candidate).exists():
            return str(candidate)
    return None


def litatoli_binary() -> str | None:
    """The Litatoli binary, by the order every test here agrees on.

    The environment variable first, because that is the one a caller controls;
    then the PATH; then the developer layout, which is a convenience and not a
    contract.
    """
    return _first_existing(
        os.environ.get("NAZELO_TRUST_LITATOLI_BINARY"),
        shutil.which("litatoli"),
        "/workspace/_LITATOLI/litatoli/target/release/litatoli",
        "/workspace/_LITATOLI/litatoli/target/debug/litatoli",
    )


def pimatika_cli() -> str | None:
    return _first_existing(
        os.environ.get("PIMATIKA_CLI"),
        shutil.which("pimatika-cli"),
        "/workspace/_PIMATIKA/pimatika/target/release/pimatika-cli",
        "/workspace/_PIMATIKA/pimatika/target/debug/pimatika-cli",
    )


#: The keys `examples/conclusive/*.signed.yaml` are signed with. They are in
#: the repository and documented as published; see `keys/README.md` there.
_EXAMPLE_KEYS = (Path(__file__).resolve().parent.parent / "examples"
                 / "conclusive" / "keys")
EXAMPLE_SIGNING_KEY = _EXAMPLE_KEYS / "example-signing.key"
EXAMPLE_ED25519_KEY = _EXAMPLE_KEYS / "example-ed25519.key"

# Installed for the WHOLE suite, overriding whatever the host has configured.
#
# Most of what this package asserts runs an example permit, and the enforcer
# verifies a permit's MAC with the shared signing key before it will load one. So
# the key is not a property of the machine running the tests — it is a property
# of the fixtures, and the suite has to use the one the fixtures were signed
# with. Reading the host's key instead had both failure modes at once: with no
# key configured, fourteen tests skipped in silence and the run reported green;
# with a developer's own key configured, the same tests FAILED, because a key
# that is not the fixtures' does not verify the fixtures.
#
# Set here rather than in a fixture so it reaches the subprocesses the E2E
# tests spawn, and before any test module is imported, since several decide at
# import time whether to skip.
if EXAMPLE_SIGNING_KEY.exists():
    os.environ["LITATOLI_KEY_FILE"] = str(EXAMPLE_SIGNING_KEY)
    os.environ["LITATOLI_ED25519_KEY_FILE"] = str(EXAMPLE_ED25519_KEY)
    # The hex forms take precedence over the files in litatoli's resolution, so
    # a leftover one would quietly win over what was just installed.
    for _name in ("LITATOLI_SIGNING_KEY", "LITATOLI_ED25519_KEY"):
        os.environ.pop(_name, None)


# The default chain lives in the user's state directory, outside any
# workspace. A test that runs with the default must not write into the real
# one of whoever runs the suite, so the whole session — and the subprocesses it
# spawns — gets a state directory of its own.
import tempfile as _tempfile

os.environ["NAZELO_TRUST_STATE_DIR"] = _tempfile.mkdtemp(prefix="nazelo-trust-state-")


def signing_key() -> str | None:
    return _first_existing(
        os.environ.get("LITATOLI_KEY_FILE"),
        str(Path.home() / ".config/litatoli/signing.key"),
    )


_MISSING = {
    "the Litatoli binary (NAZELO_TRUST_LITATOLI_BINARY)": litatoli_binary,
    "the PimaTika CLI (PIMATIKA_CLI)": pimatika_cli,
    # The signing key is not in here: it is committed beside the examples, so a
    # machine cannot be missing it. It is listed only if the files are gone.
    "the published example signing key (examples/conclusive/keys)": signing_key,
}

if os.environ.get("NAZELO_TRUST_REQUIRE_COMPOSITION_COVERAGE") == "1":
    absent = [name for name, resolve in _MISSING.items() if resolve() is None]
    if absent:
        raise RuntimeError(
            "NAZELO_TRUST_REQUIRE_COMPOSITION_COVERAGE=1 demands the whole "
            "stack run here, and these are missing: " + "; ".join(absent) + ". "
            "Build the sibling engines and generate a key, or unset the "
            "variable to accept a run that proves the composition nothing."
        )

