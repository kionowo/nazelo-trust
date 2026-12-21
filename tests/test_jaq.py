"""JAQ adaptive containment wired into Trust, against the REAL pimatika binding:
drift -> a signed containment overlay applied (OVERLAY_APPLIED sealed) + an atomic
re-attach, then auto-expiry (OVERLAY_EXPIRED sealed) restoring the base policy."""

from __future__ import annotations

import os
import tempfile
import time
from pathlib import Path

import pytest

from nazelo_trust.jaq import (
    DriftBaseline,
    JaqController,
    reduced_rules,
    restricted_hosts,
)

_PERMIT = Path(__file__).resolve().parent.parent / "examples" / "conclusive" / "permit.signed.yaml"


def _key_available() -> bool:
    return bool(os.environ.get("LITATOLI_SIGNING_KEY")
                or os.environ.get("LITATOLI_KEY_FILE")
                or Path.home().joinpath(".config/litatoli/signing.key").exists())


pytestmark = pytest.mark.skipif(
    not (_PERMIT.exists() and _key_available()),
    reason="needs the signed permit fixture and a litatoli signing key")


def _controller(ttl=300, run_id=""):
    import pimatika
    log = tempfile.mktemp(suffix=".jsonl")
    enf = pimatika.PimatikaEnforcer(_PERMIT.read_text(), audit=True, evidence_log_path=log)
    acc = pimatika.DriftAccumulator()
    calls = []
    ctl = JaqController(enforcer=enf, accumulator=acc,
                        baseline=DriftBaseline(1, 1, 1),
                        reconfigure=lambda ov: calls.append(ov),
                        overlay_ttl_seconds=ttl, run_id=run_id)
    return ctl, calls, log


_TARGET = "https://api.example.com"


def test_no_drift_proposes_nothing():
    ctl, calls, _ = _controller()
    ctl.record(_TARGET, 1)  # a single tiny request, high baseline -> no drift
    ctl.baseline = DriftBaseline(10_000, 10_000, 10_000)
    assert ctl.evaluate(_TARGET) is None
    assert calls == []


def test_drift_applies_a_signed_overlay_and_reconfigures_and_seals():
    ctl, calls, log = _controller()
    for _ in range(200):
        ctl.record(_TARGET, 10)
    overlay = ctl.evaluate(_TARGET)
    assert overlay is not None
    # It only RESTRICTS the drifting target.
    assert overlay["restricted_targets"] == [_TARGET]
    assert overlay["base_permit_digest"] == ctl.enforcer.permit_digest
    # The atomic re-attach was called with the applied overlay.
    assert calls == [overlay]
    assert ctl.active_overlay == overlay
    # PimaTika sealed the transition into the chain.
    assert "OVERLAY_APPLIED" in Path(log).read_text()


def test_the_sealed_transition_names_the_run_it_contains():
    import json

    ctl, _calls, log = _controller(run_id="RUN-JAQ-1")
    for _ in range(200):
        ctl.record(_TARGET, 10)
    assert ctl.evaluate(_TARGET)["run_id"] == "RUN-JAQ-1"
    applied = [json.loads(line)["payload"] for line in Path(log).read_text().splitlines()
               if '"OVERLAY_APPLIED"' in line]
    assert [p["run_id"] for p in applied] == ["RUN-JAQ-1"]


def test_reduced_rules_drops_only_the_restricted_hosts():
    # Pure re-projection — no binding needed.
    class _R:
        def __init__(self, value):
            self.value = value
    base = [_R("api.example.com"), _R("cdn.example.com")]
    overlay = {"restricted_targets": ["https://api.example.com"]}
    assert restricted_hosts(overlay) == ["api.example.com"]
    kept = reduced_rules(base, overlay)
    assert [r.value for r in kept] == ["cdn.example.com"]   # reduction only


def test_tick_expires_the_overlay_and_restores_the_base():
    ctl, calls, log = _controller(ttl=1)
    for _ in range(200):
        ctl.record(_TARGET, 10)
    ctl.evaluate(_TARGET)              # apply (ttl 1s)
    assert ctl.tick() is False        # not due yet
    time.sleep(2)
    assert ctl.tick() is True         # expired
    assert ctl.active_overlay is None
    assert calls[-1] is None          # reconfigure(None) -> base policy restored
    assert "OVERLAY_EXPIRED" in Path(log).read_text()
