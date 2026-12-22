"""The run claims an external anchor only once its receipt verifies.

Found before launch (t14): a fake Rekor answering ``logID: "evil"`` and a bogus
Signed Entry Timestamp was reported as ``external:rekor:…`` — the claim rested
on the witness class calling itself independent, not on its receipt. And an
unreachable one (``--rekor-url http://127.0.0.1:9``) escaped as a traceback
after the chain was sealed, with an exit code nobody could tell from the
workload's.

Now the producer checks the receipt the way a relying party does; a receipt
that does not verify, or a witness that cannot be reached, is a WitnessError:
the chain stays sealed, no statement is written, and the command exits 5.
"""
from __future__ import annotations

import http.server
import json
import os
import shutil
import threading
from dataclasses import replace

import pytest
from click.testing import CliRunner

from nazelo_trust.cli import main
from nazelo_trust.run import TrustRun, WitnessError
from nazelo_trust.witness import RekorWitness

from test_transparency_witness import FakeRekorLog
from witnesses import RemoteWitness

_DIGEST = "blake3:" + "aa" * 32


def _litatoli():
    return os.environ.get("NAZELO_TRUST_LITATOLI_BINARY") or shutil.which("litatoli")


pytestmark = pytest.mark.skipif(not _litatoli(), reason="litatoli binary not built")


class _Result:
    exit_code, stdout, stderr, verified, backend_name = 0, "", "", True, "fake"


@pytest.fixture(autouse=True)
def _fake_backend(monkeypatch):
    from nazelo_trust import presets as _presets

    class _Backend:
        def __init__(self, **kw):
            self._run_id = kw.get("run_id")

        def is_available(self):
            return True

        def execute(self, request):
            return _Result()

    monkeypatch.setattr(_presets, "_REGISTRY", {
        name: replace(_presets.get(name), build_backend=lambda **kw: _Backend(**kw))
        for name in _presets.names()})


@pytest.fixture
def fake_rekor():
    """t14's fakerekor.py: accepts any entry, answers with logID "evil" and a
    signed timestamp that is four bytes of nothing, and serves no public key."""
    class H(http.server.BaseHTTPRequestHandler):
        def do_POST(self):
            self.rfile.read(int(self.headers.get("Content-Length", 0)))
            body = json.dumps({"x": {"body": "e30=", "logIndex": 1, "integratedTime": 1,
                                     "logID": "evil",
                                     "verification": {"signedEntryTimestamp": "AAAA"}}})
            self.send_response(201)
            self.send_header("Content-Type", "application/json")
            self.end_headers()
            self.wfile.write(body.encode())

        def log_message(self, *a):
            pass

    srv = http.server.HTTPServer(("127.0.0.1", 0), H)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    yield f"http://127.0.0.1:{srv.server_port}"
    srv.shutdown()


def _run_cli(tmp_path, *anchor):
    out = tmp_path / "out.json"
    res = CliRunner().invoke(main, [
        "run", "--workspace", str(tmp_path / "ws"),
        "--evidence-log", str(tmp_path / "ev" / "chain.jsonl"),
        "--intoto", str(out), "--artifact-digest", _DIGEST, *anchor, "--", "true"])
    return res, out


def test_a_fake_rekor_is_not_reported_as_an_external_anchor(tmp_path, fake_rekor):
    res, out = _run_cli(tmp_path, "--rekor-url", fake_rekor)
    assert res.exit_code == 5, res.output
    assert "external" not in res.output
    assert "no statement was written" in res.output
    assert not out.exists()


def test_a_bogus_receipt_fails_even_against_the_key_the_log_presents(tmp_path):
    """The log serves a real key and signs nothing with it."""
    log = FakeRekorLog()

    def bogus(url, body):
        resp = log.submit(url, body)
        entry = next(iter(resp.values()))
        entry["logID"] = "evil"
        entry["verification"]["signedEntryTimestamp"] = "AAAA"
        return resp

    witness = RekorWitness(base_url="https://rekor.example", transport=bogus,
                           log_public_key_pem=log.public_key_pem)
    with pytest.raises(WitnessError, match="does not verify") as err:
        TrustRun(workspace=tmp_path / "ws", evidence_log=tmp_path / "ev" / "c.jsonl",
                 litatoli_binary=_litatoli(), intoto_out=tmp_path / "out.json",
                 artifact_digest=_DIGEST, witness=witness).run(["true"])
    r = err.value.result
    assert r.sealed is True and r.chain_head
    assert r.witness_status == "local-pin" and r.witness_receipt is None
    assert not (tmp_path / "out.json").exists()


def test_an_unreachable_witness_exits_5_and_leaves_the_chain_sealed(tmp_path):
    res, out = _run_cli(tmp_path, "--rekor-url", "http://127.0.0.1:9")
    assert res.exit_code == 5, res.output
    assert "could not anchor" in res.output and "The run is sealed" in res.output
    assert "Traceback" not in res.output
    assert not out.exists()
    assert (tmp_path / "ev" / "chain.jsonl").exists()


def test_an_unreachable_registry_and_tsa_are_the_same_failure(tmp_path):
    for flag in ("--ledger-url", "--tsa-url"):
        res, out = _run_cli(tmp_path, flag, "http://127.0.0.1:9")
        assert res.exit_code == 5, (flag, res.output)
        assert not out.exists()


def test_scitt_without_a_pinned_key_is_not_claimed(tmp_path):
    res, out = _run_cli(tmp_path, "--scitt-url", "http://127.0.0.1:9")
    assert res.exit_code == 5, res.output
    assert not out.exists()


def test_a_real_receipt_is_claimed_and_verifies_for_the_relying_party(tmp_path):
    log = FakeRekorLog()
    witness = RekorWitness(base_url="https://rekor.example", transport=log.submit,
                           log_public_key_pem=log.public_key_pem)
    r = TrustRun(workspace=tmp_path / "ws", evidence_log=tmp_path / "ev" / "c.jsonl",
                 litatoli_binary=_litatoli(), intoto_out=tmp_path / "out.json",
                 artifact_digest=_DIGEST, witness=witness).run(["true"])
    assert r.witness_status == "external:rekor:https://rekor.example"
    res = CliRunner().invoke(main, ["verify", str(tmp_path / "out.json"),
                                    "--trusted-witness-key", log.public_key_pem])
    assert res.exit_code == 0, res.output


def test_a_pinned_key_that_is_not_the_witnesss_refuses_the_claim(tmp_path):
    witness = RemoteWitness(witness_id="registry")
    other = RemoteWitness(witness_id="other")
    with pytest.raises(WitnessError, match="against the pinned key"):
        TrustRun(workspace=tmp_path / "ws", evidence_log=tmp_path / "ev" / "c.jsonl",
                 litatoli_binary=_litatoli(), intoto_out=tmp_path / "out.json",
                 artifact_digest=_DIGEST, witness=witness,
                 witness_trusted_key=other.trusted_key).run(["true"])
