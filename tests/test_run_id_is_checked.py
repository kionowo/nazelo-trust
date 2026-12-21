"""A caller's --run-id names one run, and is a run id.

Found before launch (t14): two runs under ``--run-id same`` went into one
chain, and ``report --run-id same`` showed them as one run, each run's
records read as the other's; ``--run-id ''`` silently became a generated id,
and an id with a newline split the run's one-line summary.
"""
from __future__ import annotations

from dataclasses import replace

import pytest
from click.testing import CliRunner

from nazelo_trust.cli import main
from nazelo_trust.run import TrustError, TrustRun


class _Result:
    exit_code, stdout, stderr, verified, backend_name = 0, "", "", True, "fake"


@pytest.fixture(autouse=True)
def ran(monkeypatch):
    from nazelo_trust import presets as _presets
    commands = []

    class _Backend:
        def __init__(self, **kw):
            self._run_id = kw.get("run_id")

        def is_available(self):
            return True

        def execute(self, request):
            commands.append(request.command)
            return _Result()

    monkeypatch.setattr(_presets, "_REGISTRY", {
        name: replace(_presets.get(name), build_backend=lambda **kw: _Backend(**kw))
        for name in _presets.names()})
    return commands


@pytest.mark.parametrize("bad", ["", "x\ny", "a b", "../up", "-flag", "é", "x" * 129])
def test_a_malformed_run_id_is_refused_before_anything_runs(tmp_path, ran, bad):
    with pytest.raises(TrustError, match="is not a run id"):
        TrustRun(workspace=tmp_path / "ws",
                 evidence_log=tmp_path / "ev" / "c.jsonl").run(["true"], run_id=bad)
    assert ran == []


@pytest.mark.parametrize("good", ["CI-1234", "gh:run.42+1", "9f2c0e", "ticket@team_7"])
def test_the_ids_a_ci_hands_over_are_accepted(tmp_path, good):
    r = TrustRun(workspace=tmp_path / "ws", evidence_log=tmp_path / "ev" / "c.jsonl",
                 litatoli_binary="/nonexistent").run(["true"], run_id=good)
    assert r.run_id == good


def test_a_run_id_already_in_the_chain_is_refused(tmp_path, ran):
    log = tmp_path / "ev" / "c.jsonl"
    log.parent.mkdir()
    log.write_text('{"seq": 1, "payload": {"run_id": "same"}}\n')
    with pytest.raises(TrustError, match="already names a run"):
        TrustRun(workspace=tmp_path / "ws", evidence_log=log).run(["true"], run_id="same")
    # Nor may it take a probe's id of an earlier run.
    log.write_text('{"seq": 1, "payload": {"run_id": "base.probe-1"}}\n')
    with pytest.raises(TrustError, match="already names a run"):
        TrustRun(workspace=tmp_path / "ws", evidence_log=log).run(["true"], run_id="base")
    assert ran == []


def test_the_command_refuses_an_empty_or_multiline_id(tmp_path):
    for bad in ("", "x\ny"):
        res = CliRunner().invoke(main, [
            "run", "--workspace", str(tmp_path / "ws"),
            "--evidence-log", str(tmp_path / "ev" / "c.jsonl"),
            "--run-id", bad, "--", "true"])
        assert res.exit_code == 2, res.output
        assert "is not a run id" in res.output
