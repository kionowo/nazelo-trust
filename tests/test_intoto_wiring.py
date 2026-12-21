"""`--intoto` wiring: a run assembles its canonical assertions and writes a
portable, third-party-verifiable attestation — fail-closed on the artifact."""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from nazelo_trust.intoto import verify_runtime_enforcement
from nazelo_trust.run import (
    TrustResult,
    TrustRun,
    TrustError,
    _build_run_assertions,
    _emit_intoto,
)


def _outcome(**over):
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


def test_build_run_assertions_are_honestly_classed():
    a = _build_run_assertions(
        run_id="run-1", artifact_digest="blake3:aaa",
        egress_governed=True, permit_digest="blake3:pol",
    )
    by = {x.assertion_type: x.assurance_class.value for x in a}
    assert by["workload.output"] == "imported"   # never carries absence
    assert by["policy.decision"] == "observed"
    assert by["egress.enforced"] == "enforced"


def test_egress_says_it_held_destinations_only_without_l7():
    """Without the L7 proxy nothing applied the permit's methods or payload sizes
    to the traffic; the assertion says so instead of implying the contract."""
    def scope(**kw):
        a = _build_run_assertions(run_id="run-1", artifact_digest="blake3:aaa",
                                  egress_governed=True, permit_digest="blake3:pol", **kw)
        return next(x for x in a if x.assertion_type == "egress.enforced").completeness_scope

    assert "destinations" in scope()
    assert "not inspected" in scope()
    assert "--l7" in scope()
    assert "L7 proxy" in scope(l7_interposed=True)
    assert "not inspected" not in scope(l7_interposed=True)


def test_emit_writes_a_third_party_verifiable_statement(tmp_path):
    out = tmp_path / "sub" / "att.json"
    cfg = TrustRun(intoto_out=out, artifact_digest="blake3:aaa")
    _emit_intoto(cfg, _outcome(), egress_governed=True, permit_digest="blake3:pol")

    stmt = json.loads(out.read_text())
    r = verify_runtime_enforcement(stmt, require_binding=False)
    assert r.ok, r.problems
    assert r.ceiling == "enforced"          # never attested (no external witness)
    assert stmt["predicate"]["witness_status"] == "local-pin"


def test_intoto_is_fail_closed_without_an_artifact_digest(tmp_path):
    cfg = TrustRun(intoto_out=tmp_path / "att.json")  # no artifact_digest
    with pytest.raises(TrustError):
        _emit_intoto(cfg, _outcome(), egress_governed=True, permit_digest=None)


def test_sign_is_fail_closed_without_a_signer(tmp_path, monkeypatch):
    import nazelo_trust.run as run_mod
    monkeypatch.setattr(run_mod, "_resolve_litatoli_binary", lambda _b: None)
    cfg = TrustRun(intoto_out=tmp_path / "att.json", artifact_digest="blake3:aaa",
                   sign_intoto=True)
    with pytest.raises(TrustError):
        _emit_intoto(cfg, _outcome(), egress_governed=True, permit_digest=None)
    assert not (tmp_path / "att.json.dsse").exists()


def test_sign_without_intoto_is_a_usage_error():
    from click.testing import CliRunner
    from nazelo_trust.cli import main
    res = CliRunner().invoke(main, ["run", "--sign", "--", "true"])
    assert res.exit_code != 0
    assert "nothing to sign" in res.output


_LITATOLI = Path("/workspace/_LITATOLI/litatoli/target/debug/litatoli")


@pytest.mark.skipif(not _LITATOLI.exists(), reason="litatoli debug binary not built")
def test_sign_produces_a_dsse_envelope(tmp_path, monkeypatch):
    import subprocess
    key = tmp_path / "ed25519.key"
    # LITATOLI_SIGNING_KEY set FIRST so keygen writes only the ed25519 --out key
    # (it skips the MAC key when the env var already provides it).
    monkeypatch.setenv("LITATOLI_SIGNING_KEY", "aa" * 32)
    monkeypatch.setenv("LITATOLI_ED25519_KEY_FILE", str(key))
    subprocess.run([str(_LITATOLI), "keygen", "--out", str(key)],
                   check=True, capture_output=True, text=True)

    out = tmp_path / "att.json"
    cfg = TrustRun(intoto_out=out, artifact_digest="blake3:aaa", sign_intoto=True,
                   litatoli_binary=str(_LITATOLI))
    _emit_intoto(cfg, _outcome(), egress_governed=True, permit_digest="blake3:pol")

    dsse = tmp_path / "att.json.dsse"
    assert dsse.exists(), "the signed DSSE envelope must be written"
    env = json.loads(dsse.read_text())
    assert env["payloadType"] == "application/vnd.in-toto+json"
    assert env["signatures"][0]["keyid"].startswith("ed25519:")
