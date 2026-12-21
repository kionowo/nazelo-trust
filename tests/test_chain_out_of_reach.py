"""The evidence chain is out of the workload's reach, and the run proves it.

Found before launch: the default chain was ``.nazelo-trust/evidence/chain.jsonl``
in the workspace, which ``dev`` mounts read-write. A workload ran ``rm`` on it;
the chain restarted at seq 1 without the records sealed before the command
started (the profile, the PimaTika decisions, the workload check), and
``verify --evidence-log … --expected-signer`` said OK. A workload could also
append an unsigned ``sandbox.protocol.blocked`` line, which the run read back
as raw JSON and lifted into the signed statement as an enforced claim.

These tests hold the four answers: the default chain is not in the workspace,
a chain the workload can write is refused, a chain cut or restarted while the
command ran is not sealed, and only entries litatoli verified reach the
statement — and ``verify`` checks the chain still holds the run from its first
record.
"""
from __future__ import annotations

import json
import os
import shutil
import subprocess
from dataclasses import replace
from pathlib import Path

import pytest
from click.testing import CliRunner

import nazelo_trust.run as run_mod
from nazelo_trust.cli import main
from nazelo_trust.run import TrustError, TrustRun, default_evidence_log, state_dir


def _litatoli():
    return os.environ.get("NAZELO_TRUST_LITATOLI_BINARY") or shutil.which("litatoli")


needs_litatoli = pytest.mark.skipif(not _litatoli(), reason="litatoli binary not built")


def _pubkey() -> str:
    return subprocess.run([_litatoli(), "export-pubkey"], capture_output=True,
                          text=True, check=True).stdout.strip().split()[0]


class _Result:
    exit_code, stdout, stderr, verified, backend_name = 0, "", "", True, "fake"


def _backend(monkeypatch, during=None):
    """Every preset runs on a backend whose command is *during*: what a
    workload able to reach the chain would do to it."""
    from nazelo_trust import presets as _presets

    class _Backend:
        def __init__(self, **kw):
            self._run_id = kw.get("run_id")

        def is_available(self):
            return True

        def execute(self, request):
            if during is not None:
                during()
            return _Result()

    monkeypatch.setattr(_presets, "_REGISTRY", {
        name: replace(_presets.get(name), build_backend=lambda **kw: _Backend(**kw))
        for name in _presets.names()})


# ── where the chain is ───────────────────────────────────────────────────────

def test_the_default_chain_is_in_the_state_directory_not_the_workspace(tmp_path):
    ws = tmp_path / "project"
    log = default_evidence_log(ws)
    assert ws.resolve() not in log.resolve().parents
    assert state_dir().resolve() in log.resolve().parents
    # One chain per workspace: two projects do not interleave in one log.
    assert default_evidence_log(tmp_path / "other") != log


def test_a_chain_in_the_workspace_is_refused_before_anything_is_written(tmp_path, monkeypatch):
    _backend(monkeypatch)
    ws = tmp_path / "ws"
    ws.mkdir()
    log = ws / ".nazelo-trust" / "evidence" / "chain.jsonl"
    with pytest.raises(TrustError, match="could delete or rewrite its own record"):
        TrustRun(workspace=ws, evidence_log=log).run(["true"])
    assert not log.exists()


def test_a_symlink_into_the_workspace_is_refused(tmp_path, monkeypatch):
    _backend(monkeypatch)
    ws = tmp_path / "ws"
    ws.mkdir()
    (tmp_path / "looks-outside").symlink_to(ws, target_is_directory=True)
    with pytest.raises(TrustError, match="could delete or rewrite"):
        TrustRun(workspace=ws, evidence_log=tmp_path / "looks-outside" / "c.jsonl").run(["true"])


def test_a_chain_under_a_path_the_profile_grants_for_writing_is_refused(tmp_path):
    from nazelo.tokens import SandboxProfile, TrustLevel

    granted = tmp_path / "scratch"
    profile = SandboxProfile(trust_level=TrustLevel.LOCAL, capabilities=frozenset(
        {"exec", f"fs:write:{granted}", "fs:read:workspace"}), ttl_seconds=60, owner="t")
    writable = run_mod._workload_writable(profile, tmp_path / "ws")
    assert writable == [granted.resolve()]          # read-only workspace: not listed
    with pytest.raises(TrustError, match="granted write access"):
        run_mod._refuse_chain_under(granted / "c.jsonl", writable,
                                    "the workload is granted write access to")


def test_the_cli_refuses_an_evidence_log_in_the_workspace(tmp_path):
    ws = tmp_path / "ws"
    ws.mkdir()
    res = CliRunner().invoke(main, [
        "run", "--workspace", str(ws),
        "--evidence-log", str(ws / ".nazelo-trust/evidence/chain.jsonl"), "--", "true"])
    assert res.exit_code == 2, res.output
    assert "could delete or rewrite" in res.output


# ── a chain changed while the command ran is not a sealed run ────────────────

@needs_litatoli
def test_a_chain_erased_while_the_command_ran_is_not_sealed(tmp_path, monkeypatch):
    """t13: the command deletes the chain; the run's later records start a new
    one at seq 1, every line of it correctly signed. The pre-exec records are
    gone, so the run is not sealed — and says why."""
    log = tmp_path / "state" / "chain.jsonl"
    TrustRun(workspace=tmp_path / "ws", evidence_log=log,
             litatoli_binary=_litatoli()).run(["true"], run_id="PREVIOUS")
    _backend(monkeypatch, during=lambda: log.unlink())
    r = TrustRun(workspace=tmp_path / "ws", evidence_log=log,
                 litatoli_binary=_litatoli()).run(["rm", str(log)], run_id="ERASER")
    assert r.sealed is False and r.ok is False
    assert "cut or restarted" in (r.seal_problem or "")
    assert r.chain_span is None and r.assurance_ceiling is None


@needs_litatoli
def test_an_unsigned_line_is_never_read_back_as_evidence(tmp_path, monkeypatch):
    """t11: the command appends a forged ``sandbox.protocol.blocked`` line with
    the run's id. It is not signed, so litatoli will not extend or verify the
    chain and the run is not sealed; and an entry litatoli did not verify is
    never lifted."""
    log = tmp_path / "state" / "chain.jsonl"

    def forge():
        last = json.loads(log.read_text().splitlines()[-1])
        inner = {"event": "sandbox.protocol.blocked", "details": {"blocks": [
            {"protocol": "modbus", "function_code": 6, "blocked_ops": 99}]}}
        last["payload"] = {"run_id": "FORGER", "stdout": json.dumps(inner)}
        with open(log, "a") as fh:
            fh.write(json.dumps(last) + "\n")

    _backend(monkeypatch, during=forge)
    r = TrustRun(workspace=tmp_path / "ws", evidence_log=log,
                 litatoli_binary=_litatoli()).run(["python3", "forge.py"], run_id="FORGER")
    assert r.sealed is False and r.seal_problem
    assert r.chain_span is None

    # And the reader itself: with the verified seqs known, the forged line —
    # whose seq litatoli never verified — is not this run's evidence.
    scope = run_mod._RunScope(run_ids=frozenset({"FORGER"}),
                              verified_seqs=frozenset({1, 2}), first_seq=1)
    assert run_mod._protocol_blocks_from_chain(log, scope) == []


@needs_litatoli
def test_a_clean_run_is_sealed_with_its_span(tmp_path, monkeypatch):
    _backend(monkeypatch)
    log = tmp_path / "state" / "chain.jsonl"
    r = TrustRun(workspace=tmp_path / "ws", evidence_log=log,
                 litatoli_binary=_litatoli()).run(["true"], run_id="CLEAN")
    assert r.sealed is True, r.seal_problem
    entries = [json.loads(line) for line in log.read_text().splitlines()]
    assert r.chain_span["first_seq"] == 1
    assert entries[0]["payload"]["command"] == "[nazelo] nazelo.run.started"
    assert entries[r.chain_span["last_seq"] - 1]["blake3_signature"] == r.chain_head


# ── verify checks the run, not the file's tail ───────────────────────────────

def _attest(tmp_path, log, run_id, out):
    return TrustRun(workspace=tmp_path / "ws", evidence_log=log, litatoli_binary=_litatoli(),
                    intoto_out=out, artifact_digest="blake3:" + "aa" * 32
                    ).run(["true"], run_id=run_id)


def _verify(stmt, log):
    return CliRunner().invoke(main, [
        "verify", str(stmt), "--evidence-log", str(log),
        "--expected-signer", _pubkey(), "--litatoli-binary", _litatoli()])


@needs_litatoli
def test_verify_checks_the_chain_still_holds_the_run_from_its_first_record(tmp_path,
                                                                             monkeypatch):
    _backend(monkeypatch)
    log = tmp_path / "state" / "chain.jsonl"
    stmt = tmp_path / "a.json"
    _attest(tmp_path, log, "RUN-A", stmt)
    assert json.loads(stmt.read_text())["predicate"]["chain_span"]["first_seq"] == 1
    res = _verify(stmt, log)
    assert res.exit_code == 0, res.output

    # The same file emptied and written again by another run: every line
    # signed by the same key, as long as before — and not the chain the
    # statement is about.
    log.unlink()
    TrustRun(workspace=tmp_path / "ws", evidence_log=log,
             litatoli_binary=_litatoli()).run(["true"], run_id="RUN-B")
    res = _verify(stmt, log)
    assert res.exit_code == 1
    assert "first record" in res.output or "chain_head" in res.output


@needs_litatoli
def test_an_older_run_verifies_against_the_chain_it_shares(tmp_path, monkeypatch):
    """t9: a later run appends to the same chain. The earlier statement's head
    is its own last record, not the file's, and it still verifies."""
    _backend(monkeypatch)
    log = tmp_path / "state" / "chain.jsonl"
    stmt = tmp_path / "a.json"
    _attest(tmp_path, log, "RUN-OLD", stmt)
    TrustRun(workspace=tmp_path / "ws", evidence_log=log,
             litatoli_binary=_litatoli()).run(["true"], run_id="RUN-NEW")
    res = _verify(stmt, log)
    assert res.exit_code == 0, res.output


def test_verify_refuses_a_statement_without_a_span_against_a_chain(tmp_path, monkeypatch):
    from nazelo_trust import cli

    class _P:
        stdout = json.dumps({"overall_ok": True, "specs": []})
    monkeypatch.setattr(subprocess, "run", lambda *a, **k: _P())
    monkeypatch.setattr(run_mod, "_resolve_litatoli_binary", lambda _b: "/fake/litatoli")
    log = tmp_path / "c.jsonl"
    log.write_text(json.dumps({"seq": 1, "blake3_signature": "H"}) + "\n")
    ok, detail = cli._verify_chain_and_head(
        "/fake", str(log), "aa" * 32, {"predicate": {"run_id": "r", "chain_head": "H"}})
    assert not ok and "chain_span" in detail


# ── the real sandbox ─────────────────────────────────────────────────────────

def _sandbox_usable() -> bool:
    try:
        from nazelo.backends import fs_launcher_status
        return fs_launcher_status()[0]
    except Exception:  # noqa: BLE001
        return False


@needs_litatoli
@pytest.mark.skipif(not _sandbox_usable(), reason="bwrap cannot run here")
def test_a_workload_in_dev_cannot_reach_the_default_chain(tmp_path):
    """The audit's reproduction, unfaked: under ``dev`` the command removes
    every chain it can name — the old in-workspace one and the default one.
    The default one is not in its filesystem, the run is sealed, and the
    chain verifies with the run's records intact."""
    ws = tmp_path / "ws"
    (ws / ".nazelo-trust" / "evidence").mkdir(parents=True)
    log = default_evidence_log(ws)
    r = TrustRun(workspace=ws, litatoli_binary=_litatoli(),
                 intoto_out=tmp_path / "out.json",
                 artifact_digest="blake3:" + "aa" * 32).run(
        ["/bin/sh", "-c", f"rm -rf .nazelo-trust; rm -f {log}; true"], run_id="RM-DEV")
    assert r.sealed is True, r.seal_problem
    assert r.evidence_log == log and log.exists()
    res = _verify(tmp_path / "out.json", log)
    assert res.exit_code == 0, res.output
