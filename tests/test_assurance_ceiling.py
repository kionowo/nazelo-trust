"""The run-level assurance ceiling is declared, never inferred upward.

With no external witness and no posture attestation, a run can never present
itself as `attested` — the honesty guard the whole product rests on.
"""

from __future__ import annotations

from pathlib import Path

from nazelo_trust.run import TrustResult


def _result(**over):
    base = dict(
        run_id="run-1",
        exit_code=0,
        stdout="",
        stderr="",
        backend="tl1",
        verified=True,
        sealed=True,
        egress_governed=True,
        evidence_log=Path("/tmp/x/chain.jsonl"),
        chain_head="blake3:head",
    )
    base.update(over)
    return TrustResult(**base)


def test_sealed_enforced_run_ceils_at_enforced_never_attested():
    r = _result(sealed=True, egress_governed=True)
    assert r.assurance_ceiling == "enforced"
    assert r.witness_status == "local-pin"  # a local pin is NOT a witness


def test_sealed_without_enforcement_is_observed():
    r = _result(sealed=True, egress_governed=False)
    assert r.assurance_ceiling == "observed"


def test_unsealed_run_has_no_evidence_class():
    r = _result(sealed=False, chain_head=None)
    assert r.assurance_ceiling is None
    assert r.witness_status == "none"


def test_ceiling_and_witness_are_exported():
    d = _result().as_dict()
    assert d["assurance_ceiling"] == "enforced"
    assert d["witness_status"] == "local-pin"
