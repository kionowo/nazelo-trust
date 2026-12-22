"""`nazelo-trust report`: one run, read back from its sealed chain.

What has to hold for the page to be worth handing to a reviewer:

* nothing is presented as checked unless verify-chain checked it, against a
  key the reader pinned;
* a run whose program did not match, or whose drop counter was unreadable,
  is not shown as a pass;
* the program's own account is never presented as evidence;
* evidence nobody here wrote cannot run code in the page.
"""

from __future__ import annotations

import json
import shutil
from pathlib import Path

import pytest
from click.testing import CliRunner

from nazelo_trust.cli import main
from nazelo_trust.report import ReportError, build_report, render_html
from nazelo_trust.run import _resolve_litatoli_binary

_HERE = Path(__file__).resolve().parent.parent / "examples" / "conclusive"
_CHAIN = _HERE / "sample-chain.jsonl"
_PUB = _HERE / "sample-chain.pubkey"
_HEAD = _HERE / "sample-chain.head"

_OK = {"status": "verified", "overall_ok": True,
       "metrics": {"ed25519_signed": 3, "total_entries": 3, "head_pinned": True,
                   "proves": "chain integrity"}}
_UNCHECKED = {"status": "not_checked", "why": "no signer key pinned"}


def _nz(seq, event, details, run_id="R"):
    return json.dumps({"seq": seq, "run_id": run_id, "evidence_type": "command_attest",
                       "payload": {"command": f"[nazelo] {event}", "exit_code": 0,
                                   "stdout": json.dumps({"event": event, "details": details})}})


def _decision(seq, target, allowed, run_id="R", permit="blake3:aa"):
    p = {"target": target, "event_type": "EGRESS_ALLOWED" if allowed else "EGRESS_DENIED",
         "permit_digest": permit, "purpose": "p", "data_class": "public"}
    if not allowed:
        p["decision_reason"] = "TARGET_NOT_IN_USAGE_CONTRACTS"
    return json.dumps({"seq": seq, "run_id": run_id,
                       "evidence_type": "PIMATIKA_EGRESS_DECISION", "payload": p})


def _write(tmp_path, *lines):
    path = tmp_path / "chain.jsonl"
    path.write_text("\n".join(lines) + "\n", encoding="utf-8")
    return path


# --- read from the sample run -------------------------------------------------


def test_the_sample_run_reads_back_section_by_section():
    rep = build_report(_CHAIN, integrity=_OK)
    assert rep["run_id"] == "RUN-CONCLUSIVE" and rep["entries_in_run"] == 12
    assert rep["workload"]["status"] == "verified"
    assert rep["workload"]["checks"][0]["path"] == "probe.py"
    verdicts = {r["target"]: r["allowed"] for r in rep["decisions"]["rows"]}
    assert verdicts == {"https://example.com": True, "https://1.1.1.1": False}
    assert {d["family"] for d in rep["enforcement"]["drops"]} == {"ipv4", "ipv6"}
    assert rep["enforcement"]["volumes"][0]["bytes"] > 0
    assert rep["ok"] is True


def test_unchecked_integrity_is_never_a_pass_and_says_so_first():
    rep = build_report(_CHAIN, integrity=_UNCHECKED)
    assert rep["ok"] is False
    page = render_html(rep)
    assert page.index("NOT CHECKED") < page.index("Was it the program")
    assert "Nothing below is verified" in page


def test_a_refused_integrity_check_fails_the_report():
    rep = build_report(_CHAIN, integrity={"status": "failed", "overall_ok": False})
    assert rep["ok"] is False
    assert "refused this chain" in render_html(rep)


# --- what makes a run not a pass ----------------------------------------------


def test_a_refused_workload_fails_the_report(tmp_path):
    chain = _write(tmp_path, _nz(1, "nazelo.workload.refused", {
        "permit_digest": "blake3:aa",
        "checks": [{"field": "code_digest", "path": "app.py", "declared": "blake3:11",
                    "observed": "blake3:22", "ok": False,
                    "reason": "workload_digest_mismatch"}]}))
    rep = build_report(chain, integrity=_OK)
    assert rep["workload"]["status"] == "failed" and rep["ok"] is False
    assert "refused before launch" in rep["enforcement"]["why"]


def test_an_unreadable_drop_counter_fails_the_enforcement_section(tmp_path):
    chain = _write(tmp_path,
                   _nz(1, "sandbox.network.grant", {"policy": "p"}),
                   _nz(2, "sandbox.network.blocked", {"block_evidence_available": False,
                                                      "drops": []}))
    rep = build_report(chain, integrity=_OK)
    assert rep["enforcement"]["status"] == "failed"
    assert "could not be read" in rep["enforcement"]["why"]
    assert rep["ok"] is False


def test_a_run_without_a_permit_says_nothing_was_compared(tmp_path):
    chain = _write(tmp_path, _nz(1, "sandbox.create", {"trust_level": 1}))
    rep = build_report(chain, integrity=_OK)
    assert rep["workload"]["status"] == "absent"
    assert rep["decisions"]["status"] == "absent"
    assert rep["enforcement"]["status"] == "absent"


def test_decisions_from_two_manifests_are_flagged(tmp_path):
    chain = _write(tmp_path, _decision(1, "https://a", True, permit="blake3:aa"),
                   _decision(2, "https://b", True, permit="blake3:bb"))
    page = render_html(build_report(chain, integrity=_OK))
    assert "2 different permits" in page


# --- picking the run ----------------------------------------------------------


def test_two_runs_need_a_run_id(tmp_path):
    chain = _write(tmp_path, _decision(1, "https://a", True, run_id="A"),
                   _decision(2, "https://b", True, run_id="B"))
    with pytest.raises(ReportError) as exc:
        build_report(chain, integrity=_OK)
    assert exc.value.reason == "run_ambiguous"
    rep = build_report(chain, integrity=_OK, run_id="B")
    assert [r["target"] for r in rep["decisions"]["rows"]] == ["https://b"]


def test_an_unknown_run_id_is_refused(tmp_path):
    chain = _write(tmp_path, _decision(1, "https://a", True))
    with pytest.raises(ReportError) as exc:
        build_report(chain, integrity=_OK, run_id="nope")
    assert exc.value.reason == "run_not_found"


# --- the page -----------------------------------------------------------------


def test_the_programs_account_is_labelled_not_evidence():
    page = render_html(build_report(_CHAIN, integrity=_OK))
    assert "its own account, not evidence" in page
    assert "Counted by the filter itself" in page


def test_evidence_cannot_run_code_in_the_page(tmp_path):
    hostile = '</code></td><script>alert(1)</script><img src=x onerror=alert(2)>'
    chain = _write(tmp_path, _decision(1, hostile, False),
                   _nz(2, "nazelo.workload.output", {"stdout": hostile, "exit_code": 0}))
    page = render_html(build_report(chain, integrity=_OK))
    assert "<script" not in page.lower()
    assert "<img" not in page.lower()
    assert "&lt;script&gt;" in page


def test_the_page_loads_nothing():
    page = render_html(build_report(_CHAIN, integrity=_OK))
    for needle in ("<script", "<link", "src=", "@import", "url("):
        assert needle not in page.lower(), needle


# --- the command, against the real verifier -----------------------------------

_LITATOLI = _resolve_litatoli_binary(None) or shutil.which("litatoli")
needs_litatoli = pytest.mark.skipif(not _LITATOLI, reason="litatoli binary not found")


@needs_litatoli
def test_cli_passes_a_pinned_untouched_chain(tmp_path):
    out = tmp_path / "run.html"
    res = CliRunner().invoke(main, ["report", str(_CHAIN), "--pubkey", str(_PUB),
                                    "--head", str(_HEAD), "-o", str(out)])
    assert res.exit_code == 0, res.output
    assert "✓ verified" in out.read_text(encoding="utf-8")


@needs_litatoli
def test_cli_without_a_pinned_key_exits_1():
    res = CliRunner().invoke(main, ["report", str(_CHAIN), "--json"])
    assert res.exit_code == 1
    assert json.loads(res.output)["integrity"]["status"] == "not_checked"


@needs_litatoli
def test_cli_refuses_another_signer():
    res = CliRunner().invoke(main, ["report", str(_CHAIN), "--pubkey", "00" * 32,
                                    "--head", str(_HEAD), "--json"])
    assert res.exit_code == 1
    assert json.loads(res.output)["integrity"]["status"] == "failed"


@needs_litatoli
def test_cli_sees_an_edited_chain(tmp_path):
    edited = tmp_path / "chain.jsonl"
    edited.write_text(_CHAIN.read_text().replace("https://1.1.1.1", "https://1.1.1.2"))
    res = CliRunner().invoke(main, ["report", str(edited), "--pubkey", str(_PUB),
                                    "--head", str(_HEAD), "--json"])
    assert res.exit_code == 1
    assert json.loads(res.output)["integrity"]["status"] == "failed"


def test_cli_unreadable_chain_exits_2(tmp_path):
    bad = tmp_path / "chain.jsonl"
    bad.write_text("not json\n")
    res = CliRunner().invoke(main, ["report", str(bad)])
    assert res.exit_code == 2
    assert "chain_unreadable" in res.output



def test_a_target_the_service_graph_narrowed_reads_as_refused(tmp_path):
    """PimaTika allowed it; the signed service graph then refused it. The page
    says what held — refused — and keeps PimaTika's verdict beside it."""
    chain = _write(
        tmp_path,
        _decision(1, "https://analytics.x", True),
        _decision(2, "https://api.x", True),
        _nz(3, "nazelo.policy.effective",
            {"target": "https://analytics.x", "allowed": False,
             "reason": "service_graph: not an out-edge of this service",
             "pimatika_allowed": True}))
    report = build_report(chain, integrity=_OK)
    rows = {r["target"]: r for r in report["decisions"]["rows"]}
    assert rows["https://analytics.x"]["allowed"] is False
    assert rows["https://analytics.x"]["pimatika_allowed"] is True
    assert rows["https://api.x"]["allowed"] is True and "pimatika_allowed" not in rows["https://api.x"]
    assert "PimaTika: ALLOW; effective" in render_html(report)
