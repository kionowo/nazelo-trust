"""Lifting JAQ overlay transitions into a portable ``containment.enforced``
assertion — adaptive containment (restrict before kill) becomes part of the
third-party-verifiable attestation, not just PimaTika's own audit."""

from __future__ import annotations

import json

from nazelo_trust.run import (
    _containment_enforced_assertion,
    _overlay_transitions_from_chain,
    _RunScope,
)

_SCOPE = _RunScope(run_ids=frozenset({"RUN-1"}))


def _pimatika_line(event_type, overlay_id, run_id="RUN-1"):
    # PimaTika seals its own entry shape: payload.event_type directly, and the
    # run the overlay contains.
    return json.dumps({"seq": 1, "evidence_type": "PIMATIKA_EGRESS_DECISION",
                       "payload": {"event_type": event_type, "overlay_id": overlay_id,
                                   "run_id": run_id,
                                   "decision_detail": event_type.lower()}})


def _nazelo_line():
    inner = json.dumps({"event": "sandbox.network.blocked", "details": {}})
    return json.dumps({"payload": {"command": "[nazelo] x", "stdout": inner}})


def test_overlay_transitions_are_extracted_and_do_not_collide_with_nazelo(tmp_path):
    log = tmp_path / "chain.jsonl"
    log.write_text("\n".join([
        _nazelo_line(),                                  # must be ignored
        _pimatika_line("OVERLAY_APPLIED", "jaq-1"),
        _pimatika_line("OVERLAY_EXPIRED", "jaq-1"),
    ]) + "\n")
    tr = _overlay_transitions_from_chain(log, _SCOPE)
    assert [t["event_type"] for t in tr] == ["OVERLAY_APPLIED", "OVERLAY_EXPIRED"]
    assert tr[0]["overlay_id"] == "jaq-1"


def test_missing_log_yields_no_transitions(tmp_path):
    assert _overlay_transitions_from_chain(tmp_path / "nope.jsonl", _SCOPE) == []


def test_containment_assertion_is_enforced_and_counts_transitions():
    tr = [
        {"event_type": "OVERLAY_APPLIED", "overlay_id": "jaq-1"},
        {"event_type": "OVERLAY_EXPIRED", "overlay_id": "jaq-1"},
        {"event_type": "OVERLAY_APPLIED", "overlay_id": "jaq-2"},
    ]
    a = _containment_enforced_assertion(run_id="r", artifact_digest="blake3:aaa",
                                        transitions=tr)
    assert a.assertion_type == "containment.enforced"
    assert a.assurance_class.value == "enforced"
    assert a.source_identity.component == "pimatika"
    assert "2 applied, 1 expired" in a.completeness_scope
    assert "jaq-1" in a.completeness_scope and "jaq-2" in a.completeness_scope


def test_overlapping_runs_each_get_their_own_transitions(tmp_path):
    # Two runs write one chain at the same moment: their overlays interleave,
    # all after both began. Position cannot tell them apart; the run id does.
    log = tmp_path / "chain.jsonl"
    log.write_text("\n".join([
        _pimatika_line("OVERLAY_APPLIED", "a-1", run_id="RUN-A"),
        _pimatika_line("OVERLAY_APPLIED", "b-1", run_id="RUN-B"),
        _pimatika_line("OVERLAY_EXPIRED", "a-1", run_id="RUN-A"),
        _pimatika_line("OVERLAY_RENEWED", "b-1", run_id="RUN-B"),
    ]) + "\n")

    def ids(run):
        scope = _RunScope(run_ids=frozenset({run}))
        return [(t["event_type"], t["overlay_id"])
                for t in _overlay_transitions_from_chain(log, scope)]

    assert ids("RUN-A") == [("OVERLAY_APPLIED", "a-1"), ("OVERLAY_EXPIRED", "a-1")]
    assert ids("RUN-B") == [("OVERLAY_APPLIED", "b-1"), ("OVERLAY_RENEWED", "b-1")]


def test_an_overlay_with_no_run_is_nobody_s_proof(tmp_path):
    # Sealed before overlays carried their run: it is left unattributed, even
    # when it was written after this run began.
    log = tmp_path / "chain.jsonl"
    log.write_text(_pimatika_line("OVERLAY_APPLIED", "legacy", run_id="") + "\n")
    assert _overlay_transitions_from_chain(log, _SCOPE) == []


def test_overlays_written_before_the_run_began_are_not_its_own(tmp_path):
    # Same run id, earlier position: a reused run id does not reach back.
    log = tmp_path / "chain.jsonl"
    log.write_text("\n".join([
        _pimatika_line("OVERLAY_APPLIED", "earlier-run"),
        _pimatika_line("OVERLAY_EXPIRED", "earlier-run"),
        _pimatika_line("OVERLAY_APPLIED", "this-run"),
    ]) + "\n")
    scope = _RunScope(run_ids=frozenset({"RUN-1"}), after_line=2)
    assert [t["overlay_id"] for t in _overlay_transitions_from_chain(log, scope)] == ["this-run"]
