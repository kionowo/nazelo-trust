"""JAQ live telemetry from the enforcer's sealed allowed-egress volume."""
import json
from pathlib import Path

from nazelo_trust.run import _allowed_egress_from_chain, _RunScope

_SCOPE = _RunScope(run_ids=frozenset({"RUN-1"}))


def _seal_line(event, details):
    return json.dumps({"payload": {"run_id": "RUN-1", "stdout": json.dumps(
        {"event": event, "details": details})}})


def test_allowed_egress_scan_sums_bytes_by_host(tmp_path):
    log = tmp_path / "chain.jsonl"
    log.write_text("\n".join([
        _seal_line("sandbox.egress.allowed",
                   {"volumes": [{"dst": "104.20.23.154", "host": "example.com",
                                 "bytes": 2048}]}),
        _seal_line("sandbox.egress.allowed",
                   {"volumes": [{"dst": "104.20.23.154", "host": "example.com",
                                 "bytes": 1024}]}),
        _seal_line("nazelo.workload.output", {}),
    ]) + "\n")
    v = _allowed_egress_from_chain(log, _SCOPE)
    assert v == {"example.com": 3}     # (2048+1024)//1024 summed = 3 kb


def test_allowed_egress_falls_back_to_ip_without_host(tmp_path):
    log = tmp_path / "chain.jsonl"
    log.write_text(_seal_line("sandbox.egress.allowed",
                   {"volumes": [{"dst": "9.9.9.9", "host": None,
                                 "bytes": 5000}]}) + "\n")
    assert _allowed_egress_from_chain(log, _SCOPE) == {"9.9.9.9": 4}


def test_no_allowed_events_is_empty(tmp_path):
    log = tmp_path / "chain.jsonl"
    log.write_text(_seal_line("nazelo.workload.output", {}) + "\n")
    assert _allowed_egress_from_chain(log, _SCOPE) == {}
