"""Handing a finished run to naZelo SaaS, to have it sealed.

Nothing is recomputed: the run already wrote its chain and the DSSE envelope
over its statement. This sends both — the chain cut at the head the statement
commits to, since a chain shared with later runs goes on growing — and naZelo
SaaS seals only once Litatoli has checked the chain against the keys this
organisation declared there, and the statement against the chain.

The token is a tenant token for naZelo SaaS (``NAZELO_SAAS_TOKEN``), the one
an orchestrator or a CI job holds. Standard library only.
"""

from __future__ import annotations

import json
import urllib.error
import urllib.request
from pathlib import Path

from . import __version__
from .receipt import ReceiptRefused, statement_of

DEFAULT_URL = "https://api.nazelo.dev"

#: Who is calling, said in the request. The edge in front of naZelo SaaS
#: refuses the anonymous ``Python-urllib/x.y`` an unnamed client sends, with a
#: 403 that never reaches the service — so without this every run is refused
#: before naZelo SaaS can seal it or say why.
USER_AGENT = f"nazelo-trust/{__version__}"


class SubmitRefused(RuntimeError):
    """naZelo SaaS refused the run. ``reason`` is its stable code, if it sent one."""

    def __init__(self, status: int, reason: str | None, message: str) -> None:
        super().__init__(message)
        self.status = status
        self.reason = reason
        self.message = message


def chain_up_to(chain_text: str, head: str) -> str:
    """The chain's lines up to and including the entry whose MAC is *head*."""
    kept = []
    for line in chain_text.splitlines(keepends=True):
        if not line.strip():
            continue
        kept.append(line if line.endswith("\n") else line + "\n")
        try:
            if json.loads(line).get("blake3_signature") == head:
                return "".join(kept)
        except ValueError:
            break
    raise ReceiptRefused("head_mismatch",
                         "the chain holds no entry at the head the statement commits to")


def submission(dsse_path: Path, evidence_log: Path, workspace_id: str | None = None) -> dict:
    """The body ``POST /api/v1/runs`` takes, from the files the run wrote."""
    envelope = json.loads(Path(dsse_path).read_text(encoding="utf-8"))
    head = (statement_of(envelope).get("predicate") or {}).get("chain_head") or ""
    body = {"dsse": envelope,
            "chain": chain_up_to(Path(evidence_log).read_text(encoding="utf-8"), head)}
    if workspace_id:
        body["workspace_id"] = workspace_id
    return body


def submit(body: dict, *, url: str, token: str, timeout: float = 60.0) -> dict:
    """POST *body* to ``{url}/api/v1/runs``; the sealed answer, or :class:`SubmitRefused`."""
    request = urllib.request.Request(
        url.rstrip("/") + "/api/v1/runs", data=json.dumps(body).encode(), method="POST",
        headers={"Content-Type": "application/json", "Authorization": f"Bearer {token}",
                 "User-Agent": USER_AGENT})
    try:
        with urllib.request.urlopen(request, timeout=timeout) as response:
            return json.loads(response.read() or b"{}")
    except urllib.error.HTTPError as exc:
        try:
            detail = json.loads(exc.read() or b"{}")
        except ValueError:
            detail = {}
        raise SubmitRefused(exc.code, detail.get("reason"),
                            detail.get("message") or detail.get("detail") or str(exc)) from exc
    except urllib.error.URLError as exc:
        raise SubmitRefused(0, None, f"naZelo SaaS is unreachable: {exc.reason}") from exc
