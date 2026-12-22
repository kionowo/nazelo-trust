"""naZelo's own answers about evidence it could not seal reach the run.

naZelo now refuses a run whose ``sandbox.create`` could not be sealed (the
result's ``reason`` is ``evidence_unsealed``; nothing ran), and reports any
other lifecycle event it could not seal in ``result.evidence_failures``.
The first is a refusal here, not a workload exit code; the second leaves the
run unsealed, so no statement is written — whatever the chain otherwise says.
"""
from __future__ import annotations

import os
import shutil
from dataclasses import replace
from types import SimpleNamespace

import pytest

from nazelo_trust.run import TrustError, TrustRun


def _litatoli():
    return os.environ.get("NAZELO_TRUST_LITATOLI_BINARY") or shutil.which("litatoli")


def _backend(monkeypatch, result):
    from nazelo_trust import presets as _presets

    class _Backend:
        def __init__(self, **kw):
            self._run_id = kw.get("run_id")

        def is_available(self):
            return True

        def execute(self, request):
            return result

    monkeypatch.setattr(_presets, "_REGISTRY", {
        name: replace(_presets.get(name), build_backend=lambda **kw: _Backend(**kw))
        for name in _presets.names()})


def _result(**kw):
    base = dict(exit_code=0, stdout="", stderr="", verified=True, backend_name="fake",
                reason=None, evidence_failures=())
    return SimpleNamespace(**{**base, **kw})


def test_an_unsealed_sandbox_create_is_a_refusal(tmp_path, monkeypatch):
    from nazelo.protocols import RunRefusal
    _backend(monkeypatch, _result(exit_code=1, reason=RunRefusal.EVIDENCE_UNSEALED,
                                  stderr="litatoli: key not found"))
    with pytest.raises(TrustError, match=r"evidence_unsealed.*key not found"):
        TrustRun(workspace=tmp_path / "ws", evidence_log=tmp_path / "ev" / "c.jsonl",
                 intoto_out=tmp_path / "out.json",
                 artifact_digest="blake3:" + "aa" * 32).run(["true"])
    assert not (tmp_path / "out.json").exists()


@pytest.mark.skipif(not _litatoli(), reason="litatoli binary not built")
def test_a_lifecycle_event_naZelo_could_not_seal_leaves_the_run_unsealed(tmp_path,
                                                                         monkeypatch):
    _backend(monkeypatch, _result(evidence_failures=(
        {"event": "sandbox.destroy", "error": "litatoli exited 1", "tolerated": False},
        {"event": "sandbox.metrics", "error": "x", "tolerated": True})))
    r = TrustRun(workspace=tmp_path / "ws", evidence_log=tmp_path / "ev" / "c.jsonl",
                 litatoli_binary=_litatoli(), intoto_out=tmp_path / "out.json",
                 artifact_digest="blake3:" + "aa" * 32).run(["true"])
    assert r.sealed is False
    assert "sandbox.destroy" in r.seal_problem and "sandbox.metrics" not in r.seal_problem
    assert r.attestation is None and not (tmp_path / "out.json").exists()
