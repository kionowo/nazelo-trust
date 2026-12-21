"""Reading a run back from what naZelo Trust produced — for a party that did
not run it.

A run leaves two things on the producer's machine: the Litatoli chain it
sealed, and the in-toto statement of what was enforced, DSSE-signed with the
same key. Whoever receives them — naZelo SaaS before it has a run sealed, an
auditor with a laptop — needs the same three answers, and this module is the
one place they are computed:

1. ``statement_of``: the statement the envelope carries, exactly.
2. ``verify_envelope``: the envelope is signed by THIS key.
3. ``run_facts``: what the chain records about the run — read from the chain,
   never from the statement's prose — after the statement's own claims have
   been re-derived (``intoto.verify_runtime_enforcement``) and the two have
   been checked to describe the same run.

What this does NOT do is verify the chain itself: its signatures, its order,
its end. That is the Litatoli verifier's job, against keys the reader pins;
``run_facts`` assumes it was done and only reads.

**What the facts rest on — ``basis``.** The chain and the statement are signed
by the PRODUCER's key. A self-consistent chain can be written by anyone who
holds that key, with no sandbox at all, and nothing here can tell it from a
real run. So every fact this returns is ``basis: "producer_reported"`` — what
the producer's own tooling recorded and signed, checked for consistency, not
proven to have executed. Proven execution needs evidence rooted in an identity
the producer does not control — a host or backend key held by someone else,
or hardware attestation of the machine — and naZelo has no such identity
today. When it does, that path sets another basis; until then no reader of
these facts may present them as more.

Pure: no sandbox, no binary, no import of ``nazelo``. A service can install
this package without its sandbox dependencies and import this module alone.

Every refusal is a :class:`ReceiptRefused` carrying a stable ``reason``.
"""

from __future__ import annotations

import base64
import binascii
import json
from typing import Any

from .posture import BOUNDARIES, probe_is_decisive
from .intoto import (
    PREDICATE_RUNTIME_ENFORCEMENT,
    PROBE_EVENT,
    STAGE_NOT_STARTED,
    STAGE_RAN,
    _membership_problems,
    statement_shape_problems,
    verify_runtime_enforcement,
)

#: The trust levels a ``sandbox.create`` may record, as a fleet names them.
_TRUST_LEVELS = {1: "TL1", 2: "TL2", 3: "TL3", 4: "TL4"}

#: Which trust level each backend enforces — the one a ``sandbox.create`` run
#: on it must record. The base backends and naZelo Critical's (names only;
#: they are what their ``sandbox.exec`` says). An extension registers its own
#: with :func:`register_backend`.
_BACKEND_LEVELS: dict[str, int] = {
    "sandbox_tl1": 1, "sandbox_tl2": 2, "sandbox_tl3": 3, "sandbox_tl4": 4,
    "sandbox_ot": 2, "sandbox_serial": 2, "sandbox_can": 2, "sandbox_ghost_chip": 2,
    "sandbox_ot_v2": 4,
}


def register_backend(name: str, trust_level: int) -> None:
    """Declare the trust level backend *name* enforces."""
    if trust_level not in _TRUST_LEVELS:
        raise ValueError(f"trust level {trust_level!r} is not 1..4")
    _BACKEND_LEVELS[name] = trust_level


class ReceiptRefused(ValueError):
    """The submission does not establish a run. ``reason`` is stable."""

    def __init__(self, reason: str, message: str) -> None:
        super().__init__(message)
        self.reason = reason
        self.message = message


def _pae(payload_type: bytes, payload: bytes) -> bytes:
    """DSSE pre-authentication encoding — what the signature covers."""
    return (b"DSSEv1 " + str(len(payload_type)).encode() + b" " + payload_type
            + b" " + str(len(payload)).encode() + b" " + payload)


def statement_of(envelope: dict) -> dict:
    """The in-toto statement *envelope* carries."""
    try:
        payload = base64.b64decode(envelope["payload"], validate=True)
        statement = json.loads(payload)
    except (KeyError, TypeError, ValueError, binascii.Error) as exc:
        raise ReceiptRefused(
            "statement_unreadable",
            f"the envelope carries no readable statement ({type(exc).__name__})") from exc
    if not isinstance(statement, dict) or \
            statement.get("predicateType") != PREDICATE_RUNTIME_ENFORCEMENT:
        raise ReceiptRefused(
            "statement_unreadable",
            "the envelope does not carry a naZelo runtime-enforcement statement")
    # Signed or not, a statement shaped otherwise is refused here, in words —
    # nothing past this point dereferences a field that is not what it claims.
    shape = statement_shape_problems(statement)
    if shape:
        raise ReceiptRefused("statement_unreadable", "; ".join(shape))
    return statement


def verify_envelope(envelope: dict, pubkey_hex: str) -> bool:
    """Whether *envelope* carries a signature by *pubkey_hex* over its payload."""
    from cryptography.exceptions import InvalidSignature
    from cryptography.hazmat.primitives.asymmetric import ed25519

    try:
        payload_type = envelope["payloadType"].encode()
        payload = base64.b64decode(envelope["payload"], validate=True)
        key = ed25519.Ed25519PublicKey.from_public_bytes(bytes.fromhex(pubkey_hex))
        signatures = envelope["signatures"]
    except (KeyError, TypeError, ValueError, AttributeError, binascii.Error):
        return False
    for sig in signatures if isinstance(signatures, list) else ():
        try:
            key.verify(base64.b64decode(sig["sig"], validate=True),
                       _pae(payload_type, payload))
            return True
        except (KeyError, TypeError, ValueError, binascii.Error, InvalidSignature):
            continue
    return False


def _chain_head(chain_text: str) -> str | None:
    last = None
    for line in chain_text.splitlines():
        if line.strip():
            last = line
    try:
        return json.loads(last).get("blake3_signature") if last else None
    except (ValueError, AttributeError):
        return None


def _events(chain_text: str, run_id: str) -> list[tuple[str, dict]]:
    """``(event, details)`` for each naZelo event the chain records for *run_id*.

    Selected on the entry's top-level ``run_id``, which the signature covers,
    not on anything inside its payload.
    """
    found: list[tuple[str, dict]] = []
    for line in chain_text.splitlines():
        if not line.strip():
            continue
        try:
            entry = json.loads(line)
        except ValueError as exc:
            raise ReceiptRefused("chain_unreadable", "a chain line is not JSON") from exc
        if not isinstance(entry, dict):
            raise ReceiptRefused("chain_unreadable", "a chain line is not an entry")
        if entry.get("run_id") != run_id:
            continue
        payload = entry.get("payload")
        try:
            if isinstance(payload, str):
                payload = json.loads(payload)
            inner = json.loads(payload["stdout"]) if isinstance(payload, dict) else None
        except (ValueError, KeyError, TypeError):
            continue     # not a naZelo event (a PimaTika decision, say)
        if isinstance(inner, dict) and isinstance(inner.get("event"), str):
            details = inner.get("details")
            found.append((inner["event"], details if isinstance(details, dict) else {}))
    return found


def _one(events, name: str, *, required: bool) -> dict | None:
    hits = [d for e, d in events if e == name]
    if len(hits) > 1:
        raise ReceiptRefused(
            "statement_contradicts_chain",
            f"the chain records {len(hits)} {name} for this run; one run has one")
    if not hits:
        if required:
            raise ReceiptRefused(
                "statement_contradicts_chain",
                f"the chain records no {name} for this run")
        return None
    return hits[0]


def _lifecycle(events, label: str) -> tuple[dict, dict, dict]:
    """``(create, exec, destroy)`` of the ONE sandbox *events* hold, checked:
    each once, all on one sandbox, in that order, the destruction recording
    the exit code the execution did."""
    create = _one(events, "sandbox.create", required=True)
    executed = _one(events, "sandbox.exec", required=True)
    destroyed = _one(events, "sandbox.destroy", required=True)
    sandbox = create.get("sandbox_id")
    if not sandbox or executed.get("sandbox_id") != sandbox \
            or destroyed.get("sandbox_id") != sandbox:
        raise ReceiptRefused(
            "statement_contradicts_chain",
            f"{label}: sandbox.create, sandbox.exec and sandbox.destroy do not "
            "name one sandbox")
    position = {name: next(i for i, (e, _d) in enumerate(events) if e == name)
                for name in ("sandbox.create", "sandbox.exec", "sandbox.destroy")}
    if not position["sandbox.create"] < position["sandbox.exec"] < position["sandbox.destroy"]:
        raise ReceiptRefused(
            "statement_contradicts_chain",
            f"{label}: the chain does not record sandbox.create, sandbox.exec and "
            "sandbox.destroy in that order")
    exit_code = executed.get("exit_code")
    if not isinstance(exit_code, int) or isinstance(exit_code, bool):
        raise ReceiptRefused(
            "statement_contradicts_chain",
            f"{label}: sandbox.exec records exit code {exit_code!r}")
    if destroyed.get("exit_code") != exit_code:
        raise ReceiptRefused(
            "statement_contradicts_chain",
            f"{label}: sandbox.exec records exit code {exit_code}, and "
            f"sandbox.destroy {destroyed.get('exit_code')!r}")
    return create, executed, destroyed


#: The events that end a sandbox's lifecycle: destroyed, or left degraded
#: with what would not go recorded for recovery.
_LIFECYCLE_ENDS = ("sandbox.destroy", "sandbox.teardown.degraded")


def _partial_lifecycle(events, label: str) -> dict:
    """``sandbox.create`` of a lifecycle a setup failure cut short, checked.

    Bounded: at most one creation, one execution and one end, all on one
    sandbox, in that order, and nothing past the creation without it. No
    events at all is a setup that failed before its sandbox was begun.
    Returns the creation, or an empty dict when there is none."""
    names = ("sandbox.create", "sandbox.exec") + _LIFECYCLE_ENDS
    seen = [(e, d) for e, d in events if e in names]
    for name in names:
        if sum(1 for e, _d in seen if e == name) > 1:
            raise ReceiptRefused("statement_contradicts_chain",
                                 f"{label}: the chain records {name} more than once")
    if sum(1 for e, _d in seen if e in _LIFECYCLE_ENDS) > 1:
        raise ReceiptRefused("statement_contradicts_chain",
                             f"{label}: the chain ends its sandbox twice")
    if not seen:
        return {}
    first, create = seen[0]
    if first != "sandbox.create":
        raise ReceiptRefused("statement_contradicts_chain",
                             f"{label}: the chain records {first} before any sandbox.create")
    sandbox = create.get("sandbox_id")
    if not sandbox or any(d.get("sandbox_id") != sandbox for _e, d in seen):
        raise ReceiptRefused("statement_contradicts_chain",
                             f"{label}: its lifecycle does not name one sandbox")
    order = [e for e, _d in seen]
    if "sandbox.exec" in order and any(order.index(end) < order.index("sandbox.exec")
                                       for end in _LIFECYCLE_ENDS if end in order):
        raise ReceiptRefused("statement_contradicts_chain",
                             f"{label}: the chain records its sandbox's end before its execution")
    return create


#: The chain event each security assertion stands on. An assertion of one of
#: these types whose event the run's chain does not hold claims something the
#: chain does not show. Types not listed have no event of their own to check
#: against, and are returned with ``chain_checked: False``.
_ASSERTION_EVENTS = {
    "egress.enforced": "sandbox.network.grant",
    "protocol.enforced": "sandbox.protocol.blocked",
    "l7.enforced": "sandbox.l7.decision",
    "actions.gate.checked": "nazelo.action.gate.blocked",
    "workload.output": "nazelo.workload.output",
}


def _probes_facts(pred: dict, chain_text: str, events, run_id: str,
                  main_create: dict, main_exec: dict) -> list[dict]:
    """The adversarial probes the statement names, matched one to one with
    the probe records this run's chain holds.

    Every :data:`PROBE_EVENT` the run sealed must be in the statement, and
    every probe in the statement must have been sealed — once: a probe left
    out is a breach that may have been hidden. Each pair agrees on probe,
    boundary, outcome and decisiveness, the last derived from the boundary
    and the run's verified backend, never taken from either side.

    A probe that ran is a whole lifecycle of its own, in another sandbox than
    the run's, on the run's own backend and trust level — a probe of another
    boundary proves nothing about this one. A probe that never started (its
    grant expired, its sandbox could not be built) left no lifecycle: it is
    accepted as recorded, ``inconclusive``, under a ceiling below
    ``attested`` only. So is one whose setup failed once its sandbox was
    begun: its lifecycle is cut short (:func:`_partial_lifecycle`), and a
    probe that reports a result never is.

    A probe whose record could not be sealed (``sealed: false``) has no
    record to match: it is reported as the producer stated it, under a
    ceiling below ``attested`` only."""
    main_sandbox = main_create.get("sandbox_id")
    backend = main_exec.get("backend_name") or ""
    records = [d for e, d in events if e == PROBE_EVENT]
    adversarial = pred.get("adversarial")
    claimed = adversarial["probes"] if adversarial is not None else []
    if not claimed and not records:
        return []

    by_run: dict = {}
    for record in records:
        key = record.get("probe_run_id")
        if key in by_run:
            raise ReceiptRefused(
                "statement_contradicts_chain",
                f"probe run {key!r} is recorded twice in this run")
        by_run[key] = record
    named = [probe["probe_run_id"] for probe in claimed]
    if len(set(named)) != len(named):
        raise ReceiptRefused("statement_contradicts_chain",
                             "the statement names one probe run twice")
    omitted = sorted(set(by_run) - set(named), key=str)
    if omitted:
        raise ReceiptRefused(
            "statement_contradicts_chain",
            f"the run recorded probe(s) the statement leaves out: {', '.join(map(str, omitted))}")

    attested = pred.get("assurance_ceiling") == "attested"
    out = []
    for probe in claimed:
        own = probe["probe_run_id"]
        label = f"probe {probe['probe']}"
        if own == run_id or not own.startswith(f"{run_id}.probe-"):
            raise ReceiptRefused(
                "statement_contradicts_chain",
                f"{label}: does not run under its own run, correlated to {run_id!r}")
        stage = probe.get("stage") or (STAGE_NOT_STARTED if probe.get("started", True) is False
                                       else STAGE_RAN)
        if probe["boundary"] not in BOUNDARIES:
            raise ReceiptRefused("statement_contradicts_chain",
                                 f"{label}: unknown boundary {probe['boundary']!r}")
        decisive = probe_is_decisive(probe["boundary"], backend)
        seen = by_run.get(own)
        if seen is None and probe.get("sealed") is False:
            # Its record failed to seal, and the statement says so: nothing in
            # the chain stands for it, and nothing attested rests on it.
            if attested:
                raise ReceiptRefused(
                    "statement_contradicts_chain",
                    f"{label}: its record was not sealed, under an attested ceiling")
            if probe["decisive"] != decisive:
                raise ReceiptRefused(
                    "statement_contradicts_chain",
                    f"{label}: is {'' if decisive else 'not '}decisive on {backend!r}, "
                    f"the statement says {probe['decisive']}")
            out.append({"probe": probe["probe"], "run_id": own,
                        "boundary": probe["boundary"], "decisive": decisive,
                        "outcome": probe["outcome"], "started": stage != STAGE_NOT_STARTED,
                        "stage": stage, "sealed": False, "sandbox_id": None})
            continue
        if seen is None:
            raise ReceiptRefused(
                "statement_contradicts_chain",
                f"{label}: this run's chain does not record it")
        seen_stage = seen.get("stage") or (STAGE_NOT_STARTED if seen.get("started") is False
                                           else STAGE_RAN)
        if seen_stage != stage:
            raise ReceiptRefused(
                "statement_contradicts_chain",
                f"{label}: the chain records stage {seen_stage!r}, the statement {stage!r}")
        for field in ("probe", "boundary", "outcome"):
            if seen.get(field) != probe[field]:
                raise ReceiptRefused(
                    "statement_contradicts_chain",
                    f"{label}: the chain records {field} {seen.get(field)!r}, "
                    f"the statement {probe[field]!r}")
        if probe["decisive"] != decisive or seen.get("decisive") != decisive:
            raise ReceiptRefused(
                "statement_contradicts_chain",
                f"{label}: is {'' if decisive else 'not '}decisive on {backend!r}, "
                f"the statement says {probe['decisive']}, the chain "
                f"{seen.get('decisive')}")

        own_events = _events(chain_text, own)
        if stage != STAGE_RAN:
            # Never ran, or ran into its setup: inconclusive, sealed with why
            # — and never the basis of attested.
            if probe["outcome"] != "inconclusive" or not seen.get("error"):
                raise ReceiptRefused(
                    "statement_contradicts_chain",
                    f"{label}: stopped at {stage!r} and does not say so as inconclusive, "
                    "with its error")
            if attested:
                raise ReceiptRefused(
                    "statement_contradicts_chain",
                    f"{label}: stopped at {stage!r}, under an attested ceiling")
            if stage == STAGE_NOT_STARTED:
                if own_events:
                    raise ReceiptRefused(
                        "statement_contradicts_chain",
                        f"{label}: said not to have started, and the chain holds its sandbox")
                create = {}
            else:
                create = _partial_lifecycle(own_events, label)
                if create and create.get("sandbox_id") == main_sandbox:
                    raise ReceiptRefused(
                        "statement_contradicts_chain",
                        f"{label}: began the run's own sandbox")
                if create and create.get("trust_level") != main_create.get("trust_level"):
                    raise ReceiptRefused(
                        "statement_contradicts_chain",
                        f"{label}: began a sandbox at trust level "
                        f"{create.get('trust_level')!r}, the run at "
                        f"{main_create.get('trust_level')!r}")
            out.append({"probe": probe["probe"], "run_id": own,
                        "boundary": probe["boundary"], "decisive": decisive,
                        "outcome": "inconclusive", "started": stage != STAGE_NOT_STARTED,
                        "stage": stage, "sealed": True,
                        "sandbox_id": create.get("sandbox_id")})
            continue

        create, executed, _destroyed = _lifecycle(own_events, label)
        if create.get("sandbox_id") == main_sandbox:
            raise ReceiptRefused(
                "statement_contradicts_chain",
                f"{label}: ran in the run's own sandbox")
        if executed.get("backend_name") != main_exec.get("backend_name") \
                or create.get("trust_level") != main_create.get("trust_level"):
            raise ReceiptRefused(
                "statement_contradicts_chain",
                f"{label}: ran on {executed.get('backend_name')!r} at trust level "
                f"{create.get('trust_level')!r}, the run on "
                f"{main_exec.get('backend_name')!r} at {main_create.get('trust_level')!r}")
        out.append({"probe": probe["probe"], "run_id": own,
                    "boundary": probe["boundary"], "decisive": decisive,
                    "outcome": probe["outcome"], "started": True,
                    "stage": STAGE_RAN, "sealed": True,
                    "sandbox_id": create.get("sandbox_id")})
    return out


def _subject(statement: dict, name: str) -> str | None:
    for s in statement.get("subject") or ():
        if s.get("name") == name:
            digest = s.get("digest") or {}
            value = digest.get("blake3") or next(iter(digest.values()), None)
            return f"blake3:{value}" if value and not str(value).startswith("blake3:") else value
    return None


def run_facts(statement: dict, chain_text: str, *,
              trusted_witness_key: str | None = None) -> dict[str, Any]:
    """What the chain establishes about the statement's run.

    Refuses (:class:`ReceiptRefused`) a malformed statement
    (``statement_unreadable``), one carrying an assertion about another run,
    artifact or policy (``assertion_foreign``), one that claims more than its
    own facts support (``over_claim``), one whose head is not this chain's
    (``head_mismatch``), and one the chain does not bear out
    (``statement_contradicts_chain``): its lifecycle, its adversarial probes —
    each a lifecycle of its own, recorded in this run — and each security
    assertion's event. The result is built from the chain and
    from the re-derived statement only — the reader never needs to trust a
    field the producer typed.
    """
    shape = statement_shape_problems(statement)
    if shape:
        raise ReceiptRefused("statement_unreadable", "; ".join(shape))
    pred = statement["predicate"]
    run_id = pred["run_id"]
    foreign = _membership_problems(statement)
    if foreign:
        raise ReceiptRefused("assertion_foreign", "; ".join(foreign))

    head = _chain_head(chain_text)
    if not head or pred.get("chain_head") != head:
        raise ReceiptRefused(
            "head_mismatch",
            "the statement commits to another chain head than this chain's last entry")

    checked = verify_runtime_enforcement(
        statement, require_binding=False, trusted_witness_key=trusted_witness_key)
    if not checked.ok:
        raise ReceiptRefused("over_claim", "; ".join(checked.problems))

    events = _events(chain_text, run_id)
    # A run that executed has a whole lifecycle, on ONE sandbox, in order:
    # created, executed, destroyed — the destruction closing the execution
    # with the same exit code. A command that exited 0 in a sandbox whose
    # teardown then failed did not succeed.
    create, executed, _destroyed = _lifecycle(events, "the run")
    sandbox = create.get("sandbox_id")
    exit_code = executed.get("exit_code")

    level = _TRUST_LEVELS.get(create.get("trust_level"))
    if level is None:
        raise ReceiptRefused(
            "statement_contradicts_chain",
            f"sandbox.create records trust level {create.get('trust_level')!r}")

    # The level the sandbox was created at must be the one its backend
    # enforces: a TL4 creation executed by bubblewrap is a TL1 run.
    backend = executed.get("backend_name")
    if backend not in _BACKEND_LEVELS:
        raise ReceiptRefused(
            "backend_unknown",
            f"sandbox.exec names backend {backend!r}, whose trust level is not known")
    if _TRUST_LEVELS[_BACKEND_LEVELS[backend]] != level:
        raise ReceiptRefused(
            "statement_contradicts_chain",
            f"sandbox.create records {level}, and {backend} enforces "
            f"{_TRUST_LEVELS[_BACKEND_LEVELS[backend]]}")
    claimed_backend = (pred.get("run_conditions") or {}).get("backend")
    if claimed_backend and backend != claimed_backend:
        raise ReceiptRefused(
            "statement_contradicts_chain",
            f"the statement names backend {claimed_backend!r}, the chain {backend!r}")

    # Counted for the run's own sandbox only: a probe's filter, or anything
    # else that wrote under this run, does not add to the run's drops.
    blocked = 0
    for e, d in events:
        if e != "sandbox.network.blocked" or d.get("sandbox_id") != sandbox:
            continue
        for drop in d.get("drops") or ():
            try:
                blocked += int(drop.get("dropped_packets") or 0)
            except (AttributeError, TypeError, ValueError) as exc:
                raise ReceiptRefused(
                    "statement_contradicts_chain",
                    "sandbox.network.blocked records an unreadable drop count") from exc

    probes = _probes_facts(pred, chain_text, events, run_id, create, executed)
    # Each security assertion against the event it stands on, in THIS run's
    # chain: an enforcement claim with no trace of the enforcer is refused.
    present = {e for e, _d in events}
    grants = {d.get("sandbox_id") for e, d in events if e == "sandbox.network.grant"}
    protocol_blocks = {d.get("sandbox_id") for e, d in events
                       if e == "sandbox.protocol.blocked"}
    assertions = []
    for a in pred["assertions"]:
        kind = a["assertion_type"]
        event = _ASSERTION_EVENTS.get(kind)
        if event is not None and event not in present:
            raise ReceiptRefused(
                "statement_contradicts_chain",
                f"{kind}: the chain records no {event} for this run")
        if kind == "egress.enforced" and sandbox not in grants:
            raise ReceiptRefused(
                "statement_contradicts_chain",
                "egress.enforced: no filter was granted to this run's sandbox")
        if kind == "protocol.enforced" and sandbox not in protocol_blocks:
            raise ReceiptRefused(
                "statement_contradicts_chain",
                "protocol.enforced: no protocol block was recorded for this run's sandbox")
        on_chain = event is not None
        if kind in ("posture.adversarial", "boundary.vsock"):
            if not probes:
                raise ReceiptRefused(
                    "statement_contradicts_chain",
                    f"{kind}: the statement carries no adversarial probe the chain shows")
            if kind == "boundary.vsock" and not any(p["boundary"] == "vsock" for p in probes):
                raise ReceiptRefused(
                    "statement_contradicts_chain",
                    "boundary.vsock: no vsock probe ran")
            on_chain = True
        assertions.append({"assertion_type": kind,
                           "assurance_class": a.get("assurance_class"),
                           "chain_checked": on_chain})

    return {
        # What every fact below rests on: see the module docstring.
        "basis": "producer_reported",
        "run_id": run_id,
        "sandbox_id": sandbox,
        "trust_level": level,
        "backend": backend,
        "exit_code": exit_code,
        "outcome": "succeeded" if exit_code == 0 else "failed",
        "egress_blocked_packets": blocked,
        "network_isolated": bool(create.get("network_isolated")),
        "capabilities": sorted(c for c in (create.get("capabilities") or ())
                               if isinstance(c, str))
        if isinstance(create.get("capabilities"), list) else [],
        "assurance_ceiling": checked.ceiling or pred.get("assurance_ceiling"),
        "assertions": assertions,
        "probes": probes,
        "workload_status": pred.get("workload_status", "not-checked"),
        "artifact_digest": _subject(statement, "artifact"),
        "policy_digest": _subject(statement, "policy")
        or (pred.get("run_conditions") or {}).get("policy_digest"),
        "chain_head": head,
        "events": [e for e, _d in events],
    }


__all__ = ["ReceiptRefused", "register_backend", "run_facts", "statement_of",
           "verify_envelope"]
