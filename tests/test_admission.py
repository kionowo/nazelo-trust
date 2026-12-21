"""The admission gate: the approved-certification store and the pre-execution
verdict that refuses an unapproved (artifact, policy, posture, backend) — the
build/test -> approval -> execution lock, fail-closed."""

from __future__ import annotations

import pytest

from nazelo_trust.admission import admission_assertion, load_approved_certs
from nazelo_trust.evidence import CertificationSubject, admits


def _write(tmp_path, lines):
    p = tmp_path / "approved.jsonl"
    p.write_text("\n".join(lines) + "\n")
    return p


_APPROVED = (
    '{"artifact_digest":"blake3:aaa","policy_digest":"blake3:pol",'
    '"posture_profile":"ci","backend":"microvm"}'
)


def test_load_reads_the_store(tmp_path):
    certs = load_approved_certs(_write(tmp_path, [_APPROVED]))
    assert len(certs) == 1
    assert certs[0].artifact_digest == "blake3:aaa"
    assert certs[0].backend == "microvm"


def test_load_ignores_blank_lines(tmp_path):
    certs = load_approved_certs(_write(tmp_path, [_APPROVED, "", "  "]))
    assert len(certs) == 1


def test_load_is_fail_closed_on_a_malformed_line(tmp_path):
    with pytest.raises(ValueError):
        load_approved_certs(_write(tmp_path, [_APPROVED, "{not json}"]))


def test_load_is_fail_closed_on_a_missing_field(tmp_path):
    with pytest.raises(ValueError):
        load_approved_certs(_write(tmp_path, ['{"artifact_digest":"blake3:aaa"}']))


def test_admission_decision_is_enforced_evidence():
    cand = CertificationSubject("blake3:aaa", "blake3:pol", "ci", "microvm")
    a = admission_assertion(run_id="r", candidate=cand, admitted=True)
    assert a.assertion_type == "admission.decision"
    assert a.assurance_class.value == "enforced"


def test_the_gate_admits_an_exact_match_and_refuses_a_policy_swap(tmp_path):
    approved = load_approved_certs(_write(tmp_path, [_APPROVED]))
    # Same artifact + posture + backend, but a DIFFERENT permit (test A / deploy B):
    swapped = CertificationSubject("blake3:aaa", "blake3:pol-B", "ci", "microvm")
    assert admits(CertificationSubject("blake3:aaa", "blake3:pol", "ci", "microvm"), approved)
    assert not admits(swapped, approved)


def test_the_gate_refuses_a_backend_downgrade(tmp_path):
    approved = load_approved_certs(_write(tmp_path, [_APPROVED]))
    downgraded = CertificationSubject("blake3:aaa", "blake3:pol", "ci", "tl1")
    assert not admits(downgraded, approved)


# --- an empty store is a gate that admits nothing ---


def _fake_backends(monkeypatch, executed):
    """Every preset gets a backend that records whether it ran."""
    from dataclasses import replace

    from nazelo_trust import presets as _presets

    class _Backend:
        backend_name = "fake"

        def __init__(self, **kwargs):
            self._run_id = kwargs.get("run_id")

        def is_available(self):
            return True

        def execute(self, request):
            executed.append(request.command)
            raise AssertionError("the backend ran a refused workload")

    monkeypatch.setattr(_presets, "_REGISTRY", {
        name: replace(_presets.get(name), build_backend=lambda **kw: _Backend(**kw))
        for name in _presets.names()
    })


def test_an_empty_store_refuses_the_run_and_nothing_executes(tmp_path, monkeypatch):
    from nazelo_trust import TrustError, TrustRun

    executed = []
    _fake_backends(monkeypatch, executed)
    empty = load_approved_certs(_write(tmp_path, []))
    assert empty == ()

    with pytest.raises(TrustError, match="admission REFUSED"):
        TrustRun(workspace=tmp_path / "ws", approved_certs=empty,
                 artifact_digest="blake3:aaa",
                 evidence_log=tmp_path / "chain.jsonl").run(["echo", "x"])
    assert executed == []


def test_an_empty_approved_certs_file_on_the_command_line_refuses(tmp_path, monkeypatch):
    from click.testing import CliRunner

    from nazelo_trust.cli import main

    executed = []
    _fake_backends(monkeypatch, executed)
    store = _write(tmp_path, [])
    out = CliRunner().invoke(main, [
        "run", "--workspace", str(tmp_path / "ws"), "--approved-certs", str(store),
        "--artifact-digest", "blake3:aaa", "--evidence-log", str(tmp_path / "c.jsonl"),
        "--", "echo", "x"])
    assert out.exit_code != 0
    assert "admission REFUSED" in out.output
    assert executed == []


def test_no_store_means_no_gate(tmp_path, monkeypatch):
    from nazelo_trust import TrustRun

    ran = []
    from dataclasses import replace

    from nazelo_trust import presets as _presets

    class _Ok:
        backend_name = "fake"

        def __init__(self, **kw):
            self._run_id = kw.get("run_id")

        def is_available(self):
            return True

        def execute(self, request):
            ran.append(1)

            class R:
                exit_code, stdout, stderr, verified, backend_name = 0, "", "", True, "fake"
            return R()

    monkeypatch.setattr(_presets, "_REGISTRY", {
        name: replace(_presets.get(name), build_backend=lambda **kw: _Ok(**kw))
        for name in _presets.names()})
    TrustRun(workspace=tmp_path / "ws", evidence_log=tmp_path / "c.jsonl").run(["echo", "x"])
    assert ran == [1]
