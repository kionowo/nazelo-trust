"""Deterministic three-brick E2E — the CI entry point.

Runs `examples/ci/run-deterministic.sh`: a local HTTP server as the ALLOWED
target (no internet, no DNS) and 1.1.1.1 as the DENIED one (dropped by the eBPF
filter locally). The permit is signed at test time against the local address, so
the run is reproducible on any host.

Needs a privileged runner: root (or passwordless sudo), the eBPF tooling, the
litatoli binary + keys, and the pimatika-cli binary. Skips cleanly otherwise —
so a plain unit-test run does not fail, while a privileged CI job exercises the
whole stack.
"""
from __future__ import annotations

import os
import shutil
import subprocess
from pathlib import Path

import pytest

_REPO = Path(__file__).resolve().parent.parent
_SCRIPT = _REPO / "examples" / "ci" / "run-deterministic.sh"


def _first_existing(*paths):
    return next((p for p in paths if p and Path(p).exists()), None)


def _litatoli_dir():
    b = _first_existing(
        os.environ.get("NAZELO_TRUST_LITATOLI_BINARY"),
        shutil.which("litatoli"),
        "/workspace/_LITATOLI/litatoli/target/release/litatoli",
    )
    return str(Path(b).parent) if b else None


def _pimatika_cli():
    return _first_existing(
        os.environ.get("PIMATIKA_CLI"),
        shutil.which("pimatika-cli"),
        "/workspace/_PIMATIKA/pimatika/target/release/pimatika-cli",
    )


def _key_file():
    return _first_existing(
        os.environ.get("LITATOLI_KEY_FILE"),
        str(Path.home() / ".config/litatoli/signing.key"),
    )


def _ed_key_file():
    return _first_existing(
        os.environ.get("LITATOLI_ED25519_KEY_FILE"),
        str(Path.home() / ".config/litatoli/ed25519.key"),
    )


def _can_elevate():
    if os.geteuid() == 0:
        return True
    return subprocess.run(["sudo", "-n", "true"], capture_output=True).returncode == 0


def _missing_prereqs():
    missing = []
    if not all(shutil.which(t) for t in ("bpftool", "tc", "clang", "nsenter")):
        missing.append("eBPF tooling (bpftool/tc/clang/nsenter)")
    if not _litatoli_dir():
        missing.append("litatoli binary")
    if not _pimatika_cli():
        missing.append("pimatika-cli binary")
    if not (_key_file() and _ed_key_file()):
        missing.append("litatoli signing keys")
    if not _can_elevate():
        missing.append("root / passwordless sudo")
    if not shutil.which("nazelo-trust"):
        missing.append("nazelo-trust on PATH")
    return missing


def _sealed_event_order(chain_text):
    """The naZelo lifecycle/network event names, in sealed (seq) order."""
    import json
    names = []
    for line in chain_text.splitlines():
        if not line.strip():
            continue
        try:
            payload = json.loads(line).get("payload", {})
            cmd = payload.get("command", "")
            if cmd.startswith("[nazelo] sandbox."):
                names.append(cmd.replace("[nazelo] ", ""))
        except (ValueError, TypeError):
            continue
    return names


def _sealed_blocked_ips(chain_text):
    """Destination IPs from the enforcer's sealed `sandbox.network.blocked`."""
    import json
    ips = []
    for line in chain_text.splitlines():
        if not line.strip():
            continue
        try:
            entry = json.loads(line)
            payload = entry.get("payload", {})
            if "sandbox.network.blocked" not in payload.get("command", ""):
                continue
            details = json.loads(payload.get("stdout", "{}")).get("details", {})
            ips.extend(d.get("dst_ip") for d in details.get("drops", []))
        except (ValueError, TypeError):
            continue
    return ips


def test_deterministic_local_e2e():
    missing = _missing_prereqs()
    if missing:
        reason = "privileged E2E prerequisites absent: " + ", ".join(missing)
        # A dedicated privileged CI job sets NAZELO_TRUST_REQUIRE_E2E=1 so a mis-configured
        # runner FAILS here instead of going green on a silent skip.
        if os.environ.get("NAZELO_TRUST_REQUIRE_E2E") == "1":
            pytest.fail(reason + " (NAZELO_TRUST_REQUIRE_E2E=1)")
        pytest.skip(reason)

    lit_dir = _litatoli_dir()
    # The sandbox workspace must live on a real filesystem — bwrap cannot bind a
    # tmpfs path like pytest's /tmp tmp_path. Use one under the repo's tree.
    ws = _REPO / ".pytest-ci-ws"
    env_kv = [
        f"LITATOLI_KEY_FILE={_key_file()}",
        f"LITATOLI_ED25519_KEY_FILE={_ed_key_file()}",
        f"PIMATIKA_CLI={_pimatika_cli()}",
        f"NAZELO_TRUST_WS={ws}",
        "RUN_ID=CI-DETERMINISTIC",
        f"PATH={lit_dir}:{os.path.dirname(shutil.which('nazelo-trust'))}:/usr/sbin:/usr/bin:/bin",
        # `sudo` clears the environment, so the development licence has to be
        # named here explicitly. This is also the shape a real deployment
        # takes: under sudo the token is found through SUDO_USER's home or
        # /etc/nazelo-trust, never through $HOME.
        "NAZELO_MOCK_LICENSE=trust",
        # naZelo honours the mock licence only under ENVIRONMENT=test.
        "ENVIRONMENT=test",
    ]
    elevate = ["sudo", "-n"] if os.geteuid() != 0 else []
    cmd = elevate + ["env", *env_kv, "bash", str(_SCRIPT)]
    # Beside the workspace, where the runner seals it: the workload cannot reach it.
    chain = Path(str(ws) + ".evidence") / "chain.jsonl"
    try:
        proc = subprocess.run(cmd, capture_output=True, text=True, timeout=300)
        # Read the sealed chain BEFORE cleanup (it is root-owned — cat via sudo).
        cat = subprocess.run(elevate + ["cat", str(chain)], capture_output=True, text=True)
        chain_text = cat.stdout if cat.returncode == 0 else ""
    finally:
        # Remove the workspace AND its durable head receipt (written at
        # ${ws}.head, a sibling of the chain dir — see the runner).
        subprocess.run(
            elevate + ["rm", "-rf", str(ws), str(ws) + ".head", str(ws) + ".evidence"],
            capture_output=True,
        )
    out = proc.stdout + proc.stderr

    # PimaTika decided both ways, from the signed permit.
    assert "ALLOW  http://" in out, out
    assert "DENY TARGET_NOT_IN_USAGE_CONTRACTS  https://192.0.2.123" in out, out
    # naZelo enforced the decisions on the wire.
    assert "OPEN" in out and "BLOCKED" in out, out
    # Litatoli sealed a chain that verifies pinned to the signer and head.
    assert "overall_ok: True" in out, out
    assert proc.returncode == 0, out

    # The enforcer's OWN drop evidence names the denied IP correctly — an
    # end-to-end endianness guard (192.0.2.123 reversed is 123.2.0.192).
    blocked_ips = _sealed_blocked_ips(chain_text)
    assert "192.0.2.123" in blocked_ips, (blocked_ips, chain_text[:2000])

    # The sealed order must match causality, not read as if the command ran
    # after the filter was revoked: create → grant → exec → blocked → revoke →
    # destroy. Assert exec precedes blocked/revoke, and destroy is last.
    order = _sealed_event_order(chain_text)
    idx = {name: order.index(name) for name in set(order)}
    assert idx["sandbox.create"] < idx["sandbox.network.grant"] < idx["sandbox.exec"], order
    assert idx["sandbox.exec"] < idx["sandbox.network.blocked"], order
    assert idx["sandbox.network.blocked"] < idx["sandbox.network.revoke"], order
    assert idx["sandbox.network.revoke"] < idx["sandbox.destroy"], order
