"""Lifting the enforcer's sealed OT protocol blocks into the attestation as an
Enforced `protocol.enforced` assertion — the OT differentiator, made portable."""

from __future__ import annotations

import json

from nazelo_trust.run import (
    _protocol_blocks_from_chain,
    _protocol_enforced_assertion,
    _RunScope,
)

_SCOPE = _RunScope(run_ids=frozenset({"RUN-1"}))


def _chain_line(event, details, run_id="RUN-1"):
    inner = json.dumps({"event": event, "profile": {}, "details": details})
    return json.dumps({"seq": 1, "payload": {"command": f"[nazelo] {event}",
                                             "run_id": run_id, "stdout": inner}})


def test_protocol_blocks_are_extracted_from_the_sealed_chain(tmp_path):
    log = tmp_path / "chain.jsonl"
    block = {"protocol": "modbus", "function_code": 5,
             "reason": "forbidden_operation", "blocked_ops": 2}
    log.write_text(
        _chain_line("nazelo.workload.output", {"note": "self-report"}) + "\n"
        + _chain_line("sandbox.protocol.blocked", {"blocks": [block]}) + "\n"
    )
    assert _protocol_blocks_from_chain(log, _SCOPE) == [block]


def test_no_protocol_event_yields_no_blocks(tmp_path):
    log = tmp_path / "chain.jsonl"
    log.write_text(_chain_line("sandbox.network.blocked", {"drops": []}) + "\n")
    assert _protocol_blocks_from_chain(log, _SCOPE) == []


def test_missing_log_is_empty(tmp_path):
    assert _protocol_blocks_from_chain(tmp_path / "nope.jsonl", _SCOPE) == []


def test_protocol_enforced_assertion_is_enforced_and_names_the_block():
    blocks = [{"protocol": "modbus", "function_code": 5, "blocked_ops": 2}]
    a = _protocol_enforced_assertion(run_id="r", artifact_digest="blake3:aaa",
                                     blocks=blocks)
    assert a.assertion_type == "protocol.enforced"
    assert a.assurance_class.value == "enforced"
    assert "modbus" in a.completeness_scope and "fc=5" in a.completeness_scope


def test_another_runs_block_is_not_this_runs(tmp_path):
    log = tmp_path / "chain.jsonl"
    block = {"protocol": "modbus", "function_code": 5}
    log.write_text(_chain_line("sandbox.protocol.blocked", {"blocks": [block]},
                               run_id="RUN-OTHER") + "\n")
    assert _protocol_blocks_from_chain(log, _SCOPE) == []
