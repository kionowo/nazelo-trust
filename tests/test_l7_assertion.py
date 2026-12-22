"""Lifting the stream proxy's L7 decisions into an Enforced ``l7.enforced``
assertion — with the transversal rule: a TLS host whose method was unseen caps
the run below Attested."""

from __future__ import annotations

import json

from nazelo_trust.evidence import AssuranceClass, WitnessStatus, derive_assurance_class
from nazelo_trust.run import _l7_decisions_from_chain, _l7_enforced_assertion, _RunScope


def _decision(host="api", action="allow", observation="complete",
              method="GET", protocol="http"):
    return {"host": host, "protocol": protocol, "action": action,
            "reason": "", "observation": observation, "method": method}


def test_cleartext_l7_is_enforced_and_fully_observed():
    a = _l7_enforced_assertion(
        run_id="r", artifact_digest="blake3:aaa",
        decisions=[_decision(action="allow"),
                   _decision(host="db", action="block", method="DELETE")])
    assert a.assertion_type == "l7.enforced"
    assert a.assurance_class.value == "enforced"
    assert a.observation_status is None          # fully observed
    assert "db" in a.completeness_scope


def test_a_tls_unseen_host_seals_observation_unavailable():
    a = _l7_enforced_assertion(
        run_id="r", artifact_digest="blake3:aaa",
        decisions=[_decision(action="allow"),
                   _decision(host="tls-host", protocol="tls",
                             observation="unavailable", method=None)])
    assert a.observation_status == "unavailable"
    # Transversal rule: even with posture + an external witness, this caps at
    # Enforced — the L7 semantics were not actually observed.
    import dataclasses
    a = dataclasses.replace(a, witness_status=WitnessStatus.external("w"))
    assert derive_assurance_class(a, posture_present=True) is AssuranceClass.ENFORCED


def test_l7_decisions_are_extracted_from_the_sealed_chain(tmp_path):
    def line(event, details):
        inner = json.dumps({"event": event, "details": details})
        return json.dumps({"payload": {"command": f"[nazelo] {event}",
                                       "run_id": "r", "stdout": inner}})
    log = tmp_path / "chain.jsonl"
    d = _decision(host="api", action="block", method="DELETE")
    log.write_text(
        line("nazelo.workload.output", {"note": "x"}) + "\n"
        + line("sandbox.l7.decision", {"decisions": [d]}) + "\n")
    scope = _RunScope(run_ids=frozenset({"r"}))
    assert _l7_decisions_from_chain(log, scope) == [d]
    assert _l7_decisions_from_chain(log, _RunScope(run_ids=frozenset({"other"}))) == []
    assert _l7_decisions_from_chain(tmp_path / "nope.jsonl", scope) == []
