"""Handing a finished run to naZelo SaaS (``--submit``).

The files are the real run's (``fixtures/receipt``); naZelo SaaS is a local
HTTP server that records what it was sent and answers as the service does.
"""

from __future__ import annotations

import json
import threading
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path

import pytest

from nazelo_trust.receipt import ReceiptRefused
from nazelo_trust import __version__
from nazelo_trust.submit import SubmitRefused, submission, submit

_F = Path(__file__).parent / "fixtures" / "receipt"


@pytest.fixture
def service():
    seen: dict = {}
    answer = {"status": 201, "body": {"run_id": "RUN-REAL-1", "seal_seq": 7,
                                      "seal_digest": "d", "already_sealed": False}}

    class Handler(BaseHTTPRequestHandler):
        def do_POST(self):
            seen["path"] = self.path
            seen["auth"] = self.headers.get("Authorization")
            seen["agent"] = self.headers.get("User-Agent")
            seen["body"] = json.loads(self.rfile.read(int(self.headers["Content-Length"])))
            data = json.dumps(answer["body"]).encode()
            self.send_response(answer["status"])
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(data)))
            self.end_headers()
            self.wfile.write(data)

        def log_message(self, *args):
            pass

    server = HTTPServer(("127.0.0.1", 0), Handler)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    yield f"http://127.0.0.1:{server.server_port}", seen, answer
    server.shutdown()


def test_the_run_is_sent_as_it_was_written(service):
    url, seen, _ = service
    body = submission(_F / "stmt.dsse", _F / "chain.jsonl")
    sealed = submit(body, url=url, token="TOKEN")
    assert sealed["seal_seq"] == 7
    assert seen["path"] == "/api/v1/runs" and seen["auth"] == "Bearer TOKEN"
    assert seen["body"]["dsse"] == json.loads((_F / "stmt.dsse").read_text(encoding="utf-8"))
    assert seen["body"]["chain"] == (_F / "chain.jsonl").read_text(encoding="utf-8")


def test_the_run_says_who_sends_it(service):
    """The edge in front of naZelo SaaS refuses Python's anonymous agent."""
    url, seen, _ = service
    submit(submission(_F / "stmt.dsse", _F / "chain.jsonl"), url=url, token="T")
    assert seen["agent"] == f"nazelo-trust/{__version__}"


def test_a_chain_that_went_on_growing_is_cut_at_the_statements_head(tmp_path):
    grown = tmp_path / "chain.jsonl"
    original = (_F / "chain.jsonl").read_text(encoding="utf-8")
    later = json.dumps({"seq": 99, "blake3_signature": "ff" * 32, "run_id": "NEXT"}) + "\n"
    grown.write_text(original + later, encoding="utf-8")
    assert submission(_F / "stmt.dsse", grown)["chain"] == original


def test_a_chain_without_the_statements_head_is_not_sent(tmp_path):
    cut = tmp_path / "chain.jsonl"
    cut.write_text("".join((_F / "chain.jsonl").read_text(encoding="utf-8")
                           .splitlines(keepends=True)[:-1]), encoding="utf-8")
    with pytest.raises(ReceiptRefused) as refused:
        submission(_F / "stmt.dsse", cut)
    assert refused.value.reason == "head_mismatch"


def test_a_refusal_carries_the_services_reason(service):
    url, _seen, answer = service
    answer["status"] = 422
    answer["body"] = {"reason": "signer_not_registered", "message": "declare your key"}
    with pytest.raises(SubmitRefused) as refused:
        submit(submission(_F / "stmt.dsse", _F / "chain.jsonl"), url=url, token="T")
    assert (refused.value.status, refused.value.reason) == (422, "signer_not_registered")


def test_submit_needs_a_signed_statement_and_a_token(monkeypatch, tmp_path):
    from click.testing import CliRunner

    from nazelo_trust.cli import main

    monkeypatch.delenv("NAZELO_SAAS_TOKEN", raising=False)
    unsigned = CliRunner().invoke(main, ["run", "--submit", "--", "true"])
    assert unsigned.exit_code != 0 and "--sign" in unsigned.output
    tokenless = CliRunner().invoke(
        main, ["run", "--submit", "--intoto", str(tmp_path / "s.json"), "--sign", "--", "true"])
    assert tokenless.exit_code != 0 and "NAZELO_SAAS_TOKEN" in tokenless.output
