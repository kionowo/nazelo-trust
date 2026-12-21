"""One run, read back from its sealed chain: what ran, what was decided, what
was enforced, and whether the record holds.

The chain already holds all of it, in twelve entries written by three engines.
Read raw, it answers none of the questions a reviewer brings: *was this the
program we signed for? what did it try to reach? what stopped it? can I trust
this file?* This module answers them in that order, from the chain alone.

**Nothing here is believed because the chain says it.** Every section is shown
under the integrity verdict of ``litatoli verify-chain``, run against the key
and head the reader pins. Without a pinned key the integrity is NOT CHECKED,
and the page says so above everything else, rather than printing a tidy summary
of a file anyone could have written.

**The workload's own account is shown, and labelled as such.** A program saying
it was blocked is not evidence that it was. The enforcer's counts and the
program's output sit in different sections, and only the first is evidence.

The HTML carries no script and loads nothing: the evidence is data nobody here
wrote, and a page that executes nothing cannot execute it.
"""

from __future__ import annotations

import html
import json
import subprocess
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Optional

__all__ = ["ReportError", "build_report", "render_html", "verify_chain"]

# Section statuses. Stable: a CI gate may compare them.
VERIFIED = "verified"
FAILED = "failed"
NOT_CHECKED = "not_checked"
ABSENT = "absent"
# Present in the chain, as the engine that wrote it recorded it. Its
# authenticity is the integrity verdict's, not something this page re-derives.
RECORDED = "recorded"


class ReportError(ValueError):
    """The chain cannot be read as one run."""

    def __init__(self, reason: str, message: str) -> None:
        super().__init__(message)
        self.reason = reason


@dataclass(frozen=True)
class _Entry:
    seq: int
    run_id: Optional[str]
    kind: str            # evidence_type, or the naZelo event name
    payload: dict
    details: dict


def _read(chain: Path) -> list[_Entry]:
    entries: list[_Entry] = []
    try:
        lines = chain.read_text(encoding="utf-8").splitlines()
    except OSError as exc:
        raise ReportError("chain_unreadable", f"cannot read {chain}: {exc}") from exc
    for n, line in enumerate(lines, 1):
        if not line.strip():
            continue
        try:
            raw = json.loads(line)
        except json.JSONDecodeError as exc:
            raise ReportError("chain_unreadable", f"line {n} is not JSON: {exc}") from exc
        payload = raw.get("payload") or {}
        kind = str(raw.get("evidence_type", ""))
        details: dict = {}
        command = str(payload.get("command", ""))
        if command.startswith("[nazelo] "):
            kind = command[len("[nazelo] "):]
            try:
                details = (json.loads(payload.get("stdout") or "{}") or {}).get("details") or {}
            except json.JSONDecodeError:
                details = {}
        entries.append(_Entry(int(raw.get("seq", n)), raw.get("run_id"), kind,
                              payload, details))
    if not entries:
        raise ReportError("chain_empty", f"{chain} holds no entry")
    return entries


def verify_chain(binary: Optional[str], chain: Path, pubkey: Optional[str],
                 head: Optional[str]) -> dict:
    """Run ``litatoli verify-chain`` and return its report, with a status.

    ``status`` is ``not_checked`` when no key is pinned or no binary is found:
    an unpinned chain verifies against whoever signed it, which includes
    somebody who rewrote it.
    """
    if not pubkey:
        return {"status": NOT_CHECKED,
                "why": "no signer key pinned (--pubkey): a chain verified against "
                       "the key it carries proves only that it agrees with itself"}
    if not binary:
        return {"status": NOT_CHECKED, "why": "the litatoli binary was not found"}
    cmd = [binary, "verify-chain", "--log-file", str(chain), "--expected-pubkey", pubkey]
    if head:
        cmd += ["--expected-head", head]
    try:
        proc = subprocess.run(cmd, capture_output=True, text=True, timeout=120)
        report = json.loads(proc.stdout or "{}")
    except (OSError, subprocess.SubprocessError, json.JSONDecodeError) as exc:
        return {"status": NOT_CHECKED, "why": f"verify-chain could not run: {exc}"}
    report["status"] = VERIFIED if report.get("overall_ok") is True else FAILED
    return report


def _pick_run(entries: list[_Entry], run_id: Optional[str]) -> str:
    runs = sorted({e.run_id for e in entries if e.run_id})
    if run_id:
        if run_id not in runs:
            raise ReportError("run_not_found",
                              f"no entry carries run_id {run_id!r}; the chain has {runs}")
        return run_id
    if len(runs) != 1:
        raise ReportError("run_ambiguous",
                          f"the chain holds {len(runs)} runs {runs}; name one with --run-id")
    return runs[0]


def _workload(entries: list[_Entry]) -> dict:
    for e in entries:
        if e.kind in ("nazelo.workload.verified", "nazelo.workload.refused"):
            return {
                "status": VERIFIED if e.kind.endswith("verified") else FAILED,
                "seq": e.seq,
                "permit_digest": e.details.get("permit_digest"),
                "checks": e.details.get("checks") or [],
            }
    return {"status": ABSENT,
            "why": "the run compared no program with a permit (it ran without --permit/--code)"}


def _decisions(entries: list[_Entry]) -> dict:
    rows = []
    for e in entries:
        if e.kind != "PIMATIKA_EGRESS_DECISION":
            continue
        p = e.payload
        rows.append({
            "seq": e.seq,
            "target": p.get("target"),
            "allowed": p.get("event_type") == "EGRESS_ALLOWED",
            "reason": p.get("decision_reason"),
            "detail": p.get("decision_detail"),
            "method": p.get("method"),
            "purpose": p.get("purpose"),
            "data_class": p.get("data_class"),
            "permit_digest": p.get("permit_digest"),
        })
    # The effective decision wins where the run's own rules overturned
    # PimaTika's: an ALLOW the signed service graph narrowed away is shown as
    # the refusal it became, PimaTika's verdict kept beside it.
    effective = {e.details.get("target"): e for e in entries
                 if e.kind == "nazelo.policy.effective"}
    for r in rows:
        e = effective.get(r["target"])
        if e is None:
            continue
        r["pimatika_allowed"] = r["allowed"]
        r["allowed"] = bool(e.details.get("allowed"))
        r["reason"] = e.details.get("reason")
        r["effective_seq"] = e.seq
    if not rows:
        return {"status": ABSENT, "why": "no PimaTika decision in this run", "rows": []}
    digests = sorted({r["permit_digest"] for r in rows if r["permit_digest"]})
    return {"status": RECORDED, "rows": rows, "permit_digests": digests}


def _enforcement(entries: list[_Entry]) -> dict:
    out: dict[str, Any] = {"status": ABSENT, "drops": [], "volumes": []}
    for e in entries:
        d = e.details
        if e.kind == "sandbox.create":
            out["trust_level"] = d.get("trust_level")
            out["capabilities"] = d.get("capabilities")
        elif e.kind == "sandbox.network.grant":
            out["status"] = RECORDED
            out["policy"] = d.get("policy")
            out["grant_seq"] = e.seq
        elif e.kind == "sandbox.exec":
            out["backend"] = d.get("backend_name")
            out["command"] = d.get("command")
            out["exit_code"] = d.get("exit_code")
        elif e.kind == "sandbox.network.blocked":
            out["blocked_seq"] = e.seq
            out["drops"] = d.get("drops") or []
            out["block_evidence_available"] = d.get("block_evidence_available")
        elif e.kind == "sandbox.egress.allowed":
            out["allowed_seq"] = e.seq
            out["volumes"] = d.get("volumes") or []
    if out["status"] == ABSENT:
        out["why"] = "no network filter was installed for this run"
    elif out.get("block_evidence_available") is False:
        out["status"] = FAILED
        out["why"] = ("the filter's drop counter could not be read: enforcement "
                      "happened, its record is incomplete")
    return out


def _self_report(entries: list[_Entry]) -> dict:
    for e in entries:
        if e.kind == "nazelo.workload.output":
            return {"seq": e.seq, "exit_code": e.details.get("exit_code"),
                    "stdout": e.details.get("stdout", ""),
                    "stderr": e.details.get("stderr", "")}
    return {}


def build_report(chain: Path, *, integrity: dict, run_id: Optional[str] = None) -> dict:
    """The report as data. ``integrity`` is :func:`verify_chain`'s result."""
    entries = _read(chain)
    rid = _pick_run(entries, run_id)
    mine = [e for e in entries if e.run_id == rid]
    sections = {
        "workload": _workload(mine),
        "decisions": _decisions(mine),
        "enforcement": _enforcement(mine),
    }
    if (sections["workload"]["status"] == FAILED
            and sections["enforcement"]["status"] == ABSENT):
        sections["enforcement"]["why"] = (
            "the program was refused before launch, so nothing ran and no "
            "filter was needed")
    metrics = integrity.get("metrics") or {}
    integ = {
        "status": integrity.get("status", NOT_CHECKED),
        "why": integrity.get("why"),
        "signed": metrics.get("ed25519_signed"),
        "total": metrics.get("total_entries"),
        "head_pinned": metrics.get("head_pinned"),
        "head": metrics.get("head"),
        "proves": metrics.get("proves"),
    }
    failed = [k for k, s in sections.items() if s["status"] == FAILED]
    ok = integ["status"] == VERIFIED and not failed
    return {
        "ok": ok,
        "run_id": rid,
        "chain": str(chain),
        "entries_in_run": len(mine),
        "entries_in_chain": len(entries),
        "integrity": integ,
        **sections,
        "self_report": _self_report(mine),
    }


# --------------------------------------------------------------------------
# HTML
# --------------------------------------------------------------------------

_LABEL = {VERIFIED: ("✓", "verified"), FAILED: ("✗", "failed"), RECORDED: ("✓", "recorded"),
          NOT_CHECKED: ("!", "NOT CHECKED"), ABSENT: ("–", "not in this run")}

_CSS = """
:root{--bg:#fbfaf8;--fg:#1d1d1b;--muted:#5d5b55;--line:#dedbd3;--card:#fff;
--ok:#1f6f43;--bad:#a12a1f;--warn:#8a5a00;--code:#f1efea}
@media (prefers-color-scheme:dark){:root{--bg:#161614;--fg:#ecebe6;--muted:#a7a59d;
--line:#34332f;--card:#1e1e1b;--ok:#6fcf97;--bad:#ff8a7a;--warn:#f2c14e;--code:#262622}}
*{box-sizing:border-box}body{margin:0;background:var(--bg);color:var(--fg);
font:15px/1.55 system-ui,-apple-system,"Segoe UI",sans-serif}
main{max-width:860px;margin:0 auto;padding:24px 16px 48px}
h1{font-size:1.45rem;margin:0 0 4px}h2{font-size:1.1rem;margin:0 0 8px}
.sub{color:var(--muted);margin:0 0 20px}
section{background:var(--card);border:1px solid var(--line);border-radius:10px;
padding:16px;margin:0 0 14px}
.st{font-weight:700;white-space:nowrap}.verified{color:var(--ok)}.failed{color:var(--bad)}
.not_checked{color:var(--warn)}.recorded{color:var(--ok)}.absent{color:var(--muted)}
.banner{border-width:2px}.banner-not_checked{border-color:var(--warn)}.banner-failed{border-color:var(--bad)}.banner-verified{border-color:var(--ok)}
table{width:100%;border-collapse:collapse;font-size:.93rem}
th,td{text-align:left;padding:6px 8px;border-top:1px solid var(--line);vertical-align:top}
th{color:var(--muted);font-weight:600}
code,pre{font:13px/1.45 ui-monospace,SFMono-Regular,Menlo,monospace;background:var(--code);
border-radius:4px}code{padding:1px 4px;overflow-wrap:anywhere}code.dg{word-break:break-all}code.p{white-space:nowrap}pre{padding:10px;overflow-x:auto;white-space:pre-wrap}
.note{color:var(--muted);font-size:.9rem;margin:8px 0 0}
.wrap{overflow-x:auto}
"""


def _e(value: Any) -> str:
    return html.escape("" if value is None else str(value), quote=True)


def _status(status: str) -> str:
    glyph, word = _LABEL.get(status, ("?", status))
    return f'<span class="st {status}">{glyph} {_e(word)}</span>'


def _head(title: str, status: str) -> str:
    return f"<h2>{_e(title)} · {_status(status)}</h2>"


def _integrity_html(i: dict) -> str:
    s = i["status"]
    parts = [f'<section class="banner banner-{s}">', _head("Is this record intact?", s)]
    if s == VERIFIED:
        pinned = ("the head is pinned, so no entry was cut from the end"
                  if i.get("head_pinned") else
                  "the head is NOT pinned: entries cut from the end would not show")
        parts.append(f"<p>All {_e(i.get('signed'))} of {_e(i.get('total'))} entries are "
                     f"signed by the key you pinned, in order, each linked to the one "
                     f"before; {pinned}.</p>")
        if i.get("proves"):
            parts.append(f'<p class="note">verify-chain says it proves: '
                         f'<q>{_e(i["proves"])}</q></p>')
    elif s == FAILED:
        parts.append("<p>verify-chain refused this chain. Nothing below can be "
                     "trusted: it is shown only so you can see what the file claims.</p>")
    else:
        parts.append(f"<p>Nothing below is verified. {_e(i.get('why'))}.</p>")
    parts.append("</section>")
    return "".join(parts)


def _workload_html(w: dict) -> str:
    out = ['<section>', _head("Was it the program the permit was signed for?", w["status"])]
    if w["status"] == ABSENT:
        out.append(f"<p>{_e(w.get('why'))}.</p>")
    else:
        out.append("<p>Before anything ran, each file's BLAKE3 digest was computed "
                   "and compared with the one the signed permit declares.</p>")
        out.append('<div class="wrap"><table><tr><th>field</th><th>path</th>'
                   '<th>declared</th><th>found</th><th></th></tr>')
        for c in w.get("checks", []):
            out.append(f"<tr><td>{_e(c.get('field'))}</td><td><code class=\"p\">{_e(c.get('path'))}</code></td>"
                       f"<td><code class=\"dg\">{_e(c.get('declared'))}</code></td>"
                       f"<td><code class=\"dg\">{_e(c.get('observed'))}</code></td>"
                       f"<td>{_status(VERIFIED if c.get('ok') else FAILED)}</td></tr>")
        out.append("</table></div>")
        out.append(f'<p class="note">permit <code>{_e(w.get("permit_digest"))}</code> · '
                   f'seq {_e(w.get("seq"))}</p>')
    out.append("</section>")
    return "".join(out)


def _decisions_html(d: dict) -> str:
    out = ['<section>', _head("What did PimaTika decide?", d["status"])]
    if d["status"] == ABSENT:
        out.append(f"<p>{_e(d.get('why'))}.</p>")
    else:
        out.append('<div class="wrap"><table><tr><th>seq</th><th>target</th><th>verdict</th>'
                   '<th>why</th><th>purpose · data class</th></tr>')
        for r in d["rows"]:
            verdict = ('<span class="st verified">ALLOW</span>' if r["allowed"]
                       else '<span class="st failed">DENY</span>')
            if "pimatika_allowed" in r and r["pimatika_allowed"] != r["allowed"]:
                was = "ALLOW" if r["pimatika_allowed"] else "DENY"
                verdict += (f' <span class="note">(PimaTika: {was}; effective, '
                            f'seq {_e(r.get("effective_seq"))})</span>')
            why = r.get("reason") or r.get("detail")
            out.append(f"<tr><td>{_e(r['seq'])}</td><td><code>{_e(r['target'])}</code></td>"
                       f"<td>{verdict}</td><td>{_e(why)}</td>"
                       f"<td>{_e(r.get('purpose'))} · {_e(r.get('data_class'))}</td></tr>")
        out.append("</table></div>")
        digests = d.get("permit_digests") or []
        if len(digests) > 1:
            out.append(f'<p class="note"><span class="st failed">✗</span> these decisions '
                       f'come from {len(digests)} different permits.</p>')
        elif digests:
            out.append(f'<p class="note">Every decision cites permit <code>{_e(digests[0])}</code>.</p>')
    out.append("</section>")
    return "".join(out)


def _enforcement_html(n: dict) -> str:
    out = ['<section>', _head("What did the network filter do?", n["status"])]
    if n["status"] == ABSENT:
        out.append(f"<p>{_e(n.get('why'))}.</p>")
    else:
        out.append(f"<p>Sandbox at trust level {_e(n.get('trust_level'))} "
                   f"(<code>{_e(n.get('backend'))}</code>), filter "
                   f"<code>{_e(n.get('policy'))}</code>. Command "
                   f"<code>{_e(n.get('command'))}</code> exited {_e(n.get('exit_code'))}.</p>")
        if n["status"] == FAILED:
            out.append(f"<p>{_e(n.get('why'))}.</p>")
        out.append("<p>Counted by the filter itself, not by the program:</p>")
        out.append('<div class="wrap"><table><tr><th></th><th>destination</th><th>port</th>'
                   '<th>packets · bytes</th><th>reason</th></tr>')
        for dr in n.get("drops", []):
            out.append(f'<tr><td><span class="st failed">dropped</span></td>'
                       f"<td><code>{_e(dr.get('dst') or dr.get('dst_ip'))}</code> ({_e(dr.get('family'))})</td>"
                       f"<td>{_e(dr.get('dport'))}/{_e(dr.get('proto'))}</td>"
                       f"<td>{_e(dr.get('dropped_packets'))} packets</td>"
                       f"<td><code>{_e(dr.get('reason'))}</code></td></tr>")
        for v in n.get("volumes", []):
            out.append(f'<tr><td><span class="st verified">let through</span></td>'
                       f"<td><code>{_e(v.get('dst'))}</code></td><td></td>"
                       f"<td>{_e(v.get('bytes'))} bytes</td><td></td></tr>")
        if not n.get("drops") and not n.get("volumes"):
            out.append('<tr><td colspan="5">no count was sealed</td></tr>')
        out.append("</table></div>")
    out.append("</section>")
    return "".join(out)


def _self_report_html(s: dict) -> str:
    if not s:
        return ""
    return ("<section><h2>What the program says it saw · "
            '<span class="st absent">its own account, not evidence</span></h2>'
            "<p>Sealed as the program printed it. A program saying it was blocked does "
            "not show that it was; the filter's counts above do.</p>"
            f"<pre>{_e(s.get('stdout'))}{_e(s.get('stderr'))}</pre></section>")


_LIMITS = (
    "The filter sees addresses and ports. Under TLS it does not see the method, "
    "the size or the content; PimaTika judged those in the process, and the "
    "decisions above are its record of that.",
    "A pinned head catches a chain cut short. It does not stop someone able to "
    "rewrite the chain and the head together; for that, the head has to be "
    "published somewhere you do not control.",
    "This page reads the chain and nothing else. The assurance level a run "
    "claims, and an attestation's witness receipt, are checked by "
    "nazelo-trust verify.",
)


def render_html(report: dict) -> str:
    """One self-contained page: no script, no font, nothing loaded."""
    verdict = ("Every check this page can make passed." if report["ok"] else
               "At least one check did not pass, or was not made. Read the sections marked so.")
    body = [
        f"<h1>Run <code>{_e(report['run_id'])}</code></h1>",
        f'<p class="sub">{_e(report["entries_in_run"])} sealed entries in '
        f'<code>{_e(report["chain"])}</code>. {_e(verdict)}</p>',
        _integrity_html(report["integrity"]),
        _workload_html(report["workload"]),
        _decisions_html(report["decisions"]),
        _enforcement_html(report["enforcement"]),
        _self_report_html(report["self_report"]),
        "<section><h2>What this page cannot tell you</h2><ul>",
        *(f"<li>{_e(x)}</li>" for x in _LIMITS),
        "</ul></section>",
    ]
    return ("<!doctype html><html lang=\"en\"><head><meta charset=\"utf-8\">"
            "<meta name=\"viewport\" content=\"width=device-width,initial-scale=1\">"
            f"<title>Run {_e(report['run_id'])}</title><style>{_CSS}</style></head>"
            f"<body><main>{''.join(body)}</main></body></html>\n")
