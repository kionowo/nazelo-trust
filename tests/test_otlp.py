"""Non-authoritative OTLP projection — structure, child spans, and the strict
'never leak a payload' rule."""
import json
from pathlib import Path

from nazelo_trust.otlp import _clean_target, run_to_otlp


def _seal(event, details):
    return json.dumps({"payload": {"stdout": json.dumps(
        {"event": event, "details": details})}})


def _statement():
    return {
        "subject": [{"name": "artifact", "digest": {"blake3": "blake3:aa"}}],
        "predicate": {"run_id": "R1", "assurance_ceiling": "enforced",
                      "witness_status": "external:rekor-1", "chain_head": "HEAD"},
    }


def _chain(tmp_path):
    log = tmp_path / "chain.jsonl"
    log.write_text("\n".join([
        _seal("PIMATIKA_EGRESS_DECISION",
              {"target": "https://api.example.com/orders?token=SECRET", "decision": "ALLOW"}),
        _seal("sandbox.network.blocked", {"drops": [{"dst": "1.1.1.1"}, {"dst": "9.9.9.9"}]}),
        _seal("sandbox.egress.allowed", {"volumes": [{"dst": "1.2.3.4", "bytes": 512}]}),
        _seal("sandbox.network.reconfigured", {}),
        _seal("nazelo.workload.output", {"stdout": "the SECRET workload output"}),
    ]) + "\n")
    return log


def test_projection_has_root_and_child_spans(tmp_path):
    otlp = run_to_otlp(_statement(), _chain(tmp_path), at_ns=1_000)
    spans = otlp["resourceSpans"][0]["scopeSpans"][0]["spans"]
    names = [s["name"] for s in spans]
    assert names[0] == "nazelo.run"
    assert "pimatika.decision" in names
    assert "nazelo.egress.blocked" in names
    assert "nazelo.egress.allowed" in names
    assert "nazelo.containment.tightened" in names


def test_never_leaks_payload_or_query_string(tmp_path):
    blob = json.dumps(run_to_otlp(_statement(), _chain(tmp_path), at_ns=1_000))
    for forbidden in ("stdout", "payload", "SECRET", "token", "orders", "workload output"):
        assert forbidden not in blob, f"OTLP leaked {forbidden!r}"
    # the decision target is reduced to the host, never the path/query
    assert "api.example.com" in blob


def test_clean_target_strips_path_and_query():
    assert _clean_target("https://api.example.com/x?token=abc") == "api.example.com"
    assert _clean_target("host:502/write") == "host:502"
    assert _clean_target(None) is None


def test_run_id_ties_every_span(tmp_path):
    otlp = run_to_otlp(_statement(), _chain(tmp_path), at_ns=1)
    spans = otlp["resourceSpans"][0]["scopeSpans"][0]["spans"]
    for s in spans:
        keys = {a["key"] for a in s["attributes"]}
        assert "nazelo.run_id" in keys
        assert len({sp["traceId"] for sp in spans}) == 1  # one trace for the run


def test_minimal_default_reduces_targets_and_hides_reasons(tmp_path):
    blob = json.dumps(run_to_otlp(_statement(), _chain(tmp_path), at_ns=1))
    assert "api.example.com" in blob          # host kept
    assert "orders" not in blob and "token" not in blob  # path/query dropped
    assert "reason" not in blob               # reasons hidden at minimal


def test_standard_keeps_full_targets_and_reasons(tmp_path):
    # add a decision with a reason
    log = tmp_path / "c.jsonl"
    log.write_text(_seal("PIMATIKA_EGRESS_DECISION",
                   {"target": "https://api.example.com/orders", "decision": "DENY",
                    "reason": "TARGET_NOT_IN_USAGE_CONTRACTS"}) + "\n")
    blob = json.dumps(run_to_otlp(_statement(), log, at_ns=1, disclosure="standard"))
    assert "/orders" in blob                  # full URL at standard
    assert "TARGET_NOT_IN_USAGE_CONTRACTS" in blob


def test_verbose_includes_workload_output_only_when_chosen(tmp_path):
    minimal = json.dumps(run_to_otlp(_statement(), _chain(tmp_path), at_ns=1))
    verbose = json.dumps(run_to_otlp(_statement(), _chain(tmp_path), at_ns=1,
                                     disclosure="verbose"))
    assert "workload output" not in minimal   # not at the safe default
    assert "workload output" in verbose       # the customer's explicit choice


def test_unknown_disclosure_falls_back_to_minimal(tmp_path):
    blob = json.dumps(run_to_otlp(_statement(), _chain(tmp_path), at_ns=1,
                                  disclosure="everything"))
    assert "orders" not in blob               # treated as minimal, fail-safe
