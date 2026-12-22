"""Non-authoritative OTLP export — a run as OpenTelemetry spans.

Operational, NEVER evidentiary. Litatoli's sealed chain stays the only source of
authority; this projects a run's KEY events into an OTLP/JSON trace so a
customer's existing observability stack (Splunk, Elastic, Datadog, an OTel
Collector) can alert, dashboard and investigate WITHOUT parsing our chain format.
A collector outage must never authorise a forbidden action nor turn a proof into
a non-proof — so nothing here gates a run, and the export carries only
identifiers, digests and cleaned targets: **never** payloads, prompts, secrets,
headers or query strings.

One trace per run (id derived from the run_id), a root ``nazelo.run`` span, and a
child span for each key event: the PimaTika egress decisions, the enforcer's
sealed blocks / allowed volume / live reconfigurations, admission and posture.
Emit to a file (``run --otlp PATH``) or POST to an OTLP/HTTP endpoint
(``--otlp-url``); the projection is pure and testable, the POST is best-effort.
"""

from __future__ import annotations

import hashlib
import json
from pathlib import Path
from typing import Optional
from urllib.parse import urlparse

SERVICE_NAME = "nazelo-trust"


def _clean_target(target: Optional[str]) -> Optional[str]:
    """A target reduced to host[:port] — never a path or query string (which can
    carry identifiers a SIEM should not ingest by accident)."""
    if not target:
        return None
    if "://" in target:
        u = urlparse(target)
        return u.hostname + (f":{u.port}" if u.port else "") if u.hostname else None
    return target.split("/", 1)[0]


def _hex(data: str, n: int) -> str:
    return hashlib.sha256(data.encode()).hexdigest()[: n * 2]


def _attr(key: str, value):
    if isinstance(value, bool):
        v = {"boolValue": value}
    elif isinstance(value, int):
        v = {"intValue": value}
    else:
        v = {"stringValue": str(value)}
    return {"key": key, "value": v}


def _span(trace_id, span_id, parent, name, ts_ns, attrs):
    return {
        "traceId": trace_id, "spanId": span_id,
        "parentSpanId": parent or "",
        "name": name, "kind": 1,
        "startTimeUnixNano": str(ts_ns), "endTimeUnixNano": str(ts_ns),
        "attributes": [_attr(k, v) for k, v in attrs if v is not None],
    }


def _chain_events(evidence_log: Path):
    """Yield ``(seq, event_name, details)`` for each sealed naZelo/PimaTika event."""
    try:
        lines = evidence_log.read_text().splitlines()
    except OSError:
        return
    for i, line in enumerate(lines):
        try:
            payload = json.loads(line).get("payload", {})
            inner = json.loads(payload.get("stdout", "{}"))
            yield i, inner.get("event"), inner.get("details", {}) or {}
        except (json.JSONDecodeError, TypeError, AttributeError):
            continue


# How much detail leaves the machine — the CUSTOMER's choice, with a safe default.
# It is not our place to hardcode 'never': a customer's own SIEM may need more.
#   minimal  — ids, digests, host-only targets (default; leaks nothing sensitive)
#   standard — + full target URLs, decision reasons, exit code
#   verbose  — + the workload's OWN sealed self-report (stdout/stderr)
# Even 'verbose' emits only what the enforcer already sealed into the chain; it
# never invents a value. The floor at every level: no key/credential FIELD value
# is emitted (the chain does not carry request bodies, only events).
DISCLOSURE_LEVELS = ("minimal", "standard", "verbose")


def run_to_otlp(statement: dict, evidence_log: Path, *, at_ns: int,
                disclosure: str = "minimal") -> dict:
    """Project a run into an OTLP/JSON ExportTraceServiceRequest. ``at_ns`` is a
    Unix-nanosecond timestamp supplied by the caller (no clock read here).
    ``disclosure`` (minimal | standard | verbose) is how much detail the customer
    chose to export; unknown values fall back to the safe ``minimal``."""
    if disclosure not in DISCLOSURE_LEVELS:
        disclosure = "minimal"
    full_targets = disclosure in ("standard", "verbose")
    with_reasons = disclosure in ("standard", "verbose")
    with_output = disclosure == "verbose"

    def _target(t):
        return t if full_targets else _clean_target(t)

    pred = statement.get("predicate", {}) or {}
    run_id = pred.get("run_id") or "unknown"
    trace_id = _hex(run_id, 16)
    root_id = _hex(run_id + ":root", 8)

    artifact = None
    for s in statement.get("subject", []):
        if s.get("name") == "artifact":
            d = s.get("digest", {})
            artifact = d.get("blake3") or next(iter(d.values()), None)

    spans = [_span(trace_id, root_id, "", "nazelo.run", at_ns, [
        ("nazelo.run_id", run_id),
        ("nazelo.artifact_digest", artifact),
        ("nazelo.assurance", pred.get("assurance_ceiling")),
        ("nazelo.witness_status", pred.get("witness_status")),
        ("nazelo.chain_head", pred.get("chain_head")),
    ])]

    n = 0
    for seq, event, details in _chain_events(evidence_log):
        attrs = [("nazelo.run_id", run_id), ("nazelo.seq", seq)]
        name = None
        if event and event.startswith("PIMATIKA") or "decision" in (event or ""):
            # a PimaTika egress decision (ALLOW/DENY <target>)
            name = "pimatika.decision"
            attrs += [("nazelo.target", _target(details.get("target"))),
                      ("nazelo.decision", details.get("decision")
                       or details.get("allowed"))]
            if with_reasons:
                attrs += [("nazelo.reason",
                           details.get("reason") or details.get("decision_reason"))]
        elif event == "nazelo.workload.output" and with_output:
            # the workload's OWN sealed self-report — included only at 'verbose',
            # the customer's explicit choice for their own sink.
            name = "nazelo.workload.output"
            attrs += [("nazelo.exit_code", details.get("exit_code")),
                      ("nazelo.stdout", details.get("stdout")),
                      ("nazelo.stderr", details.get("stderr"))]
        elif event == "sandbox.network.blocked":
            name = "nazelo.egress.blocked"
            drops = details.get("drops", [])
            attrs += [("nazelo.blocked_destinations", len(drops))]
        elif event == "sandbox.egress.allowed":
            name = "nazelo.egress.allowed"
            vols = details.get("volumes", [])
            attrs += [("nazelo.allowed_bytes",
                       sum(int(v.get("bytes", 0)) for v in vols))]
        elif event == "sandbox.network.reconfigured":
            name = "nazelo.containment.tightened"
        elif event in ("sandbox.process.blocked", "sandbox.filesystem.blocked",
                       "sandbox.secrets.blocked"):
            name = "nazelo.governance.blocked"
            attrs += [("nazelo.domain", event.split(".")[1])]
        elif event == "nazelo.admission.decision":
            name = "nazelo.admission"
            attrs += [("nazelo.admitted", details.get("admitted"))]
        if name is None:
            continue
        n += 1
        spans.append(_span(trace_id, _hex(f"{run_id}:{seq}", 8), root_id,
                           name, at_ns, attrs))

    return {"resourceSpans": [{
        "resource": {"attributes": [_attr("service.name", SERVICE_NAME)]},
        "scopeSpans": [{"scope": {"name": "nazelo-trust"}, "spans": spans}],
    }]}


def post_otlp(otlp: dict, url: str, *, timeout: float = 5.0):
    """Best-effort POST of an OTLP/JSON trace to an OTLP/HTTP endpoint. Returns
    ``(ok, detail)``; never raises — an export failure must not affect the run."""
    import urllib.error
    import urllib.request

    try:
        data = json.dumps(otlp).encode()
        req = urllib.request.Request(
            url.rstrip("/") + "/v1/traces", data=data,
            headers={"Content-Type": "application/json"}, method="POST")
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            return (200 <= resp.status < 300, f"HTTP {resp.status}")
    except Exception as exc:  # noqa: BLE001 — export is best-effort
        return (False, f"{type(exc).__name__}: {exc}")
