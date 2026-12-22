"""permit V2 decide-model wiring in a live run — the agent-action gate and the
service-graph egress narrowing.

- ``_drive_action_gate`` exercises the gate once per run: every declared class
  authorises, an undeclared class and each unapproved-HITL class are refused
  (and sealed); the refusals feed ``actions.gate.checked`` — a probe of the
  gate, Observed, never an Enforced claim about the workload's actions.
- the service graph NARROWS egress: a contract-permitted target that is not an
  out-edge of THIS service is dropped, subset-safe, never widened.
"""

from __future__ import annotations

import os
from pathlib import Path

import pytest

from nazelo_trust.run import _drive_action_gate


class _FakeRecorder:
    def __init__(self):
        self.events = []

    def record_sandbox_event(self, name, payload):
        self.events.append((name, payload))
        return True


def _rules():
    return {"default_policy": "DENY", "allowed": [
        {"action_class": "tool.search", "purpose": "research", "hitl": False},
        {"action_class": "memory.write", "purpose": "persist", "hitl": True},
    ]}


def test_action_gate_refuses_undeclared_and_unapproved_hitl():
    rec = _FakeRecorder()
    denials = _drive_action_gate(rec, "RUN-A", _rules())
    reasons = sorted(d["reason"] for d in denials)
    assert reasons == ["hitl_required", "not_in_permit"]        # exactly the two refusals
    names = [n for n, _ in rec.events]
    assert names.count("nazelo.action.gate.authorized") == 2  # both declared classes
    assert names.count("nazelo.action.gate.blocked") == 2     # undeclared + unapproved HITL


def test_action_gate_authorizes_all_declared_classes():
    rec = _FakeRecorder()
    _drive_action_gate(rec, "RUN-B", _rules())
    authed = {p["action_class"] for n, p in rec.events
              if n == "nazelo.action.gate.authorized"}
    assert authed == {"tool.search", "memory.write"}


def test_action_gate_deny_all_still_proves_refusal():
    # An action_contracts section that allows nothing still gets exercised: the
    # undeclared probe is refused (one sealed denial), nothing is authorised.
    rec = _FakeRecorder()
    denials = _drive_action_gate(rec, "RUN-C", {"default_policy": "DENY", "allowed": []})
    assert [d["reason"] for d in denials] == ["not_in_permit"]
    assert not any(n == "nazelo.action.gate.authorized" for n, _ in rec.events)


# --- service-graph narrowing (integration: real PimaTika decision) -----------

#: The key the fixture below is signed with, published in the repository (see
#: `examples/conclusive/keys/README.md`). Reading the host's key instead meant
#: this test skipped on any machine but the one that signed the fixture.
_KEY = (Path(__file__).resolve().parents[1] / "examples" / "conclusive"
        / "keys" / "example-signing.key")
_FIX = (Path(__file__).resolve().parents[1]
        / "examples" / "conclusive" / "permit.servicegraph-narrow.signed.yaml")


@pytest.mark.skipif(not _KEY.exists() or not _FIX.exists(),
                    reason="needs the example signing key + the signed fixture")
def test_service_graph_narrows_egress_subset_safe(tmp_path, monkeypatch):
    monkeypatch.setenv("LITATOLI_KEY_FILE", str(_KEY))
    ed = _KEY.parent / "example-ed25519.key"
    if ed.exists():
        monkeypatch.setenv("LITATOLI_ED25519_KEY_FILE", str(ed))
    from nazelo_trust.run import _run_pimatika

    _, decisions, projected, _ = _run_pimatika(
        str(_FIX), run_id="SGN-TEST", evidence_log=tmp_path / "c.jsonl",
        signing_key_hex=None, probes=[], audit=False)
    targets = " ".join(str(r) for r in projected)
    # the graph out-edge survives; the off-graph contract target is narrowed away
    assert "api.example.com" in targets
    assert "analytics" not in targets
    off = [d for d in decisions if "analytics" in d["target"]]
    assert off and not off[0]["allowed"]
    assert "service_graph" in (off[0]["reason"] or "")



# --- the effective decision is sealed beside PimaTika's ------------------------


def test_a_graph_refusal_is_recorded_beside_pimatikas_verdict():
    from nazelo_trust.run import EFFECTIVE_DECISION_EVENT, narrow_by_service_graph

    doc = {"workload_identity": {"service_name": "web"},
           "runtime_capabilities": {"service_graph": {"edges": [
               {"from": "web", "to": "api", "target": "https://api.x"}]}}}
    intents = [{"target": t, "name": t} for t in ("https://api.x", "https://analytics.x")]
    decisions = [{"target": t, "allowed": True, "reason": "ALLOWED_BY_CONTRACT"}
                 for t in ("https://api.x", "https://analytics.x")]
    recorded = []
    narrow_by_service_graph(doc, intents, decisions,
                            record=lambda e, d: recorded.append((e, d)))
    (event, details), = recorded
    assert event == EFFECTIVE_DECISION_EVENT
    assert details["target"] == "https://analytics.x" and details["allowed"] is False
    assert details["pimatika_allowed"] is True
    assert details["pimatika_reason"] == "ALLOWED_BY_CONTRACT"
    off = next(d for d in decisions if d["target"] == "https://analytics.x")
    assert off["pimatika_allowed"] is True and off["allowed"] is False


def test_the_run_seals_the_effective_refusal_in_its_chain(tmp_path, monkeypatch):
    """With auditing on, the run's chain — not only the returned decisions —
    holds the refusal, in this run, with the permit it was decided under."""
    import nazelo_trust.run as run_mod
    from dataclasses import replace
    from nazelo_trust import presets as _presets
    from nazelo_trust.run import EFFECTIVE_DECISION_EVENT, TrustRun, narrow_by_service_graph

    chain = []

    class _Recorder:
        def __init__(self, **kw):
            pass

        def record_sandbox_event(self, event, details):
            chain.append((event, details))
            return True

    class _Result:
        exit_code, stdout, stderr, verified, backend_name = 0, "", "", True, "fake"

    class _Backend:
        def __init__(self, **kw):
            self._run_id = kw.get("run_id")

        def is_available(self):
            return True

        def execute(self, request):
            return _Result()

    def fake_pimatika(permit, run_id, log, key, probes, audit=True, permit_yaml=None, record=None):
        # PimaTika allowed both; the graph narrows one, as _run_pimatika does.
        assert audit is True and record is not None
        doc = {"workload_identity": {"service_name": "web"},
               "runtime_capabilities": {"service_graph": {"edges": []}}}
        decisions = [{"target": "https://analytics.x", "allowed": True, "reason": "ok",
                      "purpose": "p"}]
        narrow_by_service_graph(doc, [{"target": "https://analytics.x"}], decisions,
                                record=record)
        return "blake3:permit", decisions, [], None

    permit = tmp_path / "permit.yaml"
    permit.write_text("workload_identity: {service_name: web}\n", encoding="utf-8")
    code = tmp_path / "probe.py"
    code.write_text("print(1)\n", encoding="utf-8")
    monkeypatch.setattr(_presets, "_REGISTRY", {
        name: replace(_presets.get(name), build_backend=lambda **kw: _Backend(**kw))
        for name in _presets.names()})
    monkeypatch.setattr(run_mod, "LitatoliEvidenceRecorder", _Recorder)
    monkeypatch.setattr(run_mod, "_run_pimatika", fake_pimatika)
    monkeypatch.setattr(run_mod, "_verify_workload", lambda *a, **k: {
        "ok": True, "errors": [], "reasons": [],
        "checks": [{"field": "code_digest", "observed": "blake3:" + "cd" * 32, "ok": True}]})
    monkeypatch.setattr(run_mod, "_sealed_ok", lambda *a: True)
    monkeypatch.setattr(run_mod, "_chain_head", lambda log: "blake3:h")
    TrustRun(workspace=tmp_path / "ws", evidence_log=tmp_path / "c.jsonl",
             permit=permit, code=code).run(["echo", "x"], run_id="RUN-E")
    effective = [d for e, d in chain if e == EFFECTIVE_DECISION_EVENT]
    assert effective == [{
        "target": "https://analytics.x", "purpose": "p", "allowed": False,
        "reason": "service_graph: not an out-edge of this service",
        "pimatika_allowed": True, "pimatika_reason": "ok",
        "run_id": "RUN-E", "permit_digest": "blake3:permit"}]


@pytest.mark.skipif(not _KEY.exists() or not _FIX.exists(),
                    reason="needs the litatoli signing key + the signed fixture")
def test_the_real_chain_holds_pimatikas_allow_and_the_effective_refusal(tmp_path, monkeypatch):
    """Real PimaTika, auditing on, one chain: its ALLOW for the off-graph
    target is there, and so is the refusal that overturned it."""
    import json as _json

    from nazelo.recorders.litatoli import LitatoliEvidenceRecorder

    from nazelo_trust.run import (
        EFFECTIVE_DECISION_EVENT,
        _resolve_litatoli_binary,
        _run_pimatika,
    )

    monkeypatch.setenv("LITATOLI_KEY_FILE", str(_KEY))
    ed = _KEY.parent / "example-ed25519.key"
    if ed.exists():
        monkeypatch.setenv("LITATOLI_ED25519_KEY_FILE", str(ed))
    log = tmp_path / "c.jsonl"
    recorder = LitatoliEvidenceRecorder(log_file=log, profile={"run_id": "SGN-AUDIT"},
                                        binary=_resolve_litatoli_binary(None))
    _run_pimatika(str(_FIX), run_id="SGN-AUDIT", evidence_log=log,
                  signing_key_hex=None, probes=[], audit=True,
                  record=lambda e, d: recorder.record_sandbox_event(
                      e, {**d, "run_id": "SGN-AUDIT"}))
    entries = [_json.loads(line) for line in log.read_text().splitlines() if line.strip()]
    pimatika = [e for e in entries if e.get("evidence_type") == "PIMATIKA_EGRESS_DECISION"
                and "analytics" in str(e.get("payload", {}).get("target"))]
    assert pimatika and pimatika[0]["payload"]["event_type"] == "EGRESS_ALLOWED"
    effective = [e for e in entries
                 if str((e.get("payload") or {}).get("command", "")).endswith(
                     EFFECTIVE_DECISION_EVENT)]
    assert effective and all(e.get("run_id") == "SGN-AUDIT" for e in effective)


def test_an_effective_refusal_that_cannot_be_sealed_stops_the_run(tmp_path, monkeypatch):
    """The recorder fails on the effective refusal and would succeed on every
    later entry, the closing marker included. The run refuses before its
    sandbox exists: a chain whose only word on the target is PimaTika's ALLOW
    is not a sealed run."""
    import nazelo_trust.run as run_mod
    from dataclasses import replace
    from nazelo_trust import presets as _presets
    from nazelo_trust.run import EFFECTIVE_DECISION_EVENT, TrustError, TrustRun, narrow_by_service_graph

    chain, executed = [], []

    class _Result:
        def __init__(self, verified, error=None):
            self.verified, self.error_message = verified, error

    class _Recorder:
        def __init__(self, **kw):
            pass

        def record_sandbox_event(self, event, details):
            if event == EFFECTIVE_DECISION_EVENT:
                return _Result(False, "litatoli: sealing failed")
            chain.append(event)
            return _Result(True)

    class _Backend:
        def __init__(self, **kw):
            self._run_id = kw.get("run_id")

        def is_available(self):
            return True

        def execute(self, request):
            executed.append(self._run_id)
            raise AssertionError("the sandbox must not run")

    def fake_pimatika(permit, run_id, log, key, probes, audit=True, permit_yaml=None, record=None):
        doc = {"workload_identity": {"service_name": "web"},
               "runtime_capabilities": {"service_graph": {"edges": []}}}
        decisions = [{"target": "https://analytics.x", "allowed": True, "reason": "ok"}]
        narrow_by_service_graph(doc, [{"target": "https://analytics.x"}], decisions,
                                record=record)
        return "blake3:permit", decisions, [], None

    permit = tmp_path / "permit.yaml"
    permit.write_text("workload_identity: {service_name: web}\n", encoding="utf-8")
    code = tmp_path / "probe.py"
    code.write_text("print(1)\n", encoding="utf-8")
    monkeypatch.setattr(_presets, "_REGISTRY", {
        name: replace(_presets.get(name), build_backend=lambda **kw: _Backend(**kw))
        for name in _presets.names()})
    monkeypatch.setattr(run_mod, "LitatoliEvidenceRecorder", _Recorder)
    monkeypatch.setattr(run_mod, "_run_pimatika", fake_pimatika)
    monkeypatch.setattr(run_mod, "_sealed_ok", lambda *a: True)   # the closing marker holds
    monkeypatch.setattr(run_mod, "_chain_head", lambda log: "blake3:h")

    with pytest.raises(TrustError, match="could not be sealed"):
        TrustRun(workspace=tmp_path / "ws", evidence_log=tmp_path / "c.jsonl",
                 permit=permit, code=code).run(["echo", "x"], run_id="RUN-F")
    assert executed == []
