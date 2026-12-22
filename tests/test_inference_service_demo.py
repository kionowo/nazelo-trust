"""The obstacle service, end to end — `examples/inference-service/run.sh`.

A real program (an ONNX classifier reporting to its fleet collector) built,
signed, run, read back, written as cluster policies and attacked twice. What
the script asserts on its own, this test reads back from its output:

* the release runs, its 48 results reach the collector, and the page passes;
* fleetlog's undeclared usage report is dropped by the filter;
* a swapped model and a redirected config are refused before launch, each on
  the field that changed.

Same prerequisites as the deterministic E2E, plus the PimaTika Kubernetes
export and network access the first time (numpy and onnxruntime are installed
into the example's cache). Skips without them, unless NAZELO_TRUST_REQUIRE_E2E=1.
"""
from __future__ import annotations

import importlib.util
import os
import shutil
import subprocess

import pytest

from test_ci_deterministic import (
    _REPO, _ed_key_file, _key_file, _litatoli_dir, _missing_prereqs, _pimatika_cli,
)

_SCRIPT = _REPO / "examples" / "inference-service" / "run.sh"


def test_the_obstacle_service_end_to_end():
    missing = _missing_prereqs()
    if importlib.util.find_spec("pimatika_kubernetes") is None:
        missing.append("pimatika-kubernetes")
    if missing:
        reason = "service demo prerequisites absent: " + ", ".join(missing)
        if os.environ.get("NAZELO_TRUST_REQUIRE_E2E") == "1":
            pytest.fail(reason + " (NAZELO_TRUST_REQUIRE_E2E=1)")
        pytest.skip(reason)

    ws = _REPO / ".pytest-service-ws"
    env_kv = [
        f"LITATOLI_KEY_FILE={_key_file()}",
        f"LITATOLI_ED25519_KEY_FILE={_ed_key_file()}",
        f"PIMATIKA_CLI={_pimatika_cli()}",
        f"NAZELO_TRUST_WS={ws}",
        f"PATH={_litatoli_dir()}:{os.path.dirname(shutil.which('nazelo-trust'))}:/usr/sbin:/usr/bin:/bin",
        "NAZELO_MOCK_LICENSE=trust",
        # naZelo honours the mock licence only under ENVIRONMENT=test.
        "ENVIRONMENT=test",
    ]
    elevate = ["sudo", "-n"] if os.geteuid() != 0 else []
    try:
        proc = subprocess.run(elevate + ["env", *env_kv, "bash", str(_SCRIPT)],
                              capture_output=True, text=True, timeout=900)
    finally:
        subprocess.run(elevate + ["rm", "-rf", str(ws)], capture_output=True)
    out = proc.stdout + proc.stderr

    assert proc.returncode == 0, out
    assert "classified 48 readings (0 rejected)" in out, out
    assert "sent 48 results to the fleet collector" in out, out
    assert "report ok: True | workload: verified" in out, out
    assert "198.51.100.7" in out.split("=== 3.")[1].split("=== 4.")[0], out
    assert "refused before launch: workload_identity.dependency_digest" in out, out
    assert "refused before launch: workload_identity.config_digest" in out, out
    assert "nothing more reached the collector" in out, out
