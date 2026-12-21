"""No signed statement for a run that is not sealed.

Found before launch: a run whose evidence could not be sealed still wrote its
in-toto statement and DSSE-signed it, with ``sealed: false`` nowhere in it, and
``verify --dsse --producer-key`` answered OK — a signed attestation about a
run whose evidence does not exist. And when naZelo stops a run whose seal
failed, nothing at the output path may still read as this run's proof.
"""
from __future__ import annotations

from dataclasses import replace

import pytest
from click.testing import CliRunner

from nazelo_trust.cli import main
from nazelo_trust.run import TrustError, TrustRun

_DIGEST = "blake3:" + "aa" * 32


class _Result:
    stdout, stderr, verified, backend_name = "", "", True, "fake"

    def __init__(self, exit_code=0):
        self.exit_code = exit_code


def _backend(monkeypatch, *, exit_code=0, raises=None, ran=None):
    from nazelo_trust import presets as _presets

    class _Backend:
        def __init__(self, **kw):
            self._run_id = kw.get("run_id")

        def is_available(self):
            return True

        def execute(self, request):
            if ran is not None:
                ran.append(request.command)
            if raises is not None:
                raise raises
            return _Result(exit_code)

    monkeypatch.setattr(_presets, "_REGISTRY", {
        name: replace(_presets.get(name), build_backend=lambda **kw: _Backend(**kw))
        for name in _presets.names()})


def _stale(tmp_path):
    """What an earlier, sealed run left at the same paths."""
    out = tmp_path / "out.json"
    for p in (out, tmp_path / "out.dsse", tmp_path / "out.json.dsse"):
        p.write_text('{"stale": true}\n')
    return out


def test_an_unsealed_run_writes_and_signs_no_statement(tmp_path, monkeypatch):
    _backend(monkeypatch)
    out = _stale(tmp_path)
    r = TrustRun(workspace=tmp_path / "ws", evidence_log=tmp_path / "ev" / "c.jsonl",
                 litatoli_binary="/nonexistent/litatoli", intoto_out=out,
                 artifact_digest=_DIGEST, sign_intoto=True).run(["true"])
    assert r.sealed is False
    assert r.attestation is None
    # Not a fresh statement, and not the previous run's either.
    assert not out.exists()
    assert not (tmp_path / "out.dsse").exists()
    assert not (tmp_path / "out.json.dsse").exists()


def test_the_command_says_so_and_exits_3_whatever_the_workload_returned(tmp_path,
                                                                        monkeypatch):
    _backend(monkeypatch, exit_code=7)
    out = _stale(tmp_path)
    res = CliRunner().invoke(main, [
        "run", "--workspace", str(tmp_path / "ws"),
        "--evidence-log", str(tmp_path / "ev" / "c.jsonl"),
        "--litatoli-binary", "/nonexistent/litatoli",
        "--intoto", str(out), "--sign", "--artifact-digest", _DIGEST, "--", "false"])
    assert res.exit_code == 3, res.output
    assert "no attestation written" in res.output
    assert not out.exists()


def test_a_run_naZelo_stops_is_a_refusal_and_leaves_no_statement(tmp_path, monkeypatch):
    """naZelo now fails a run whose evidence it could not seal. That reaches
    the caller as a TrustError — exit 2 at the command — not as a traceback,
    and the previous run's statement is not left at the path."""
    _backend(monkeypatch, raises=RuntimeError("evidence seal failed: litatoli exited 1"))
    out = _stale(tmp_path)
    with pytest.raises(TrustError, match="naZelo stopped the run.*evidence seal failed"):
        TrustRun(workspace=tmp_path / "ws", evidence_log=tmp_path / "ev" / "c.jsonl",
                 intoto_out=out, artifact_digest=_DIGEST).run(["true"])
    assert not out.exists()


def test_intoto_with_nothing_to_bind_to_is_refused_before_anything_runs(tmp_path,
                                                                         monkeypatch):
    ran = []
    _backend(monkeypatch, ran=ran)
    with pytest.raises(TrustError, match="--intoto requires --code"):
        TrustRun(workspace=tmp_path / "ws", evidence_log=tmp_path / "ev" / "c.jsonl",
                 intoto_out=tmp_path / "out.json").run(["true"])
    assert ran == []
