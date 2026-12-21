"""Project a validated naZelo Trust run into an in-toto **runtime-enforcement**
attestation — and verify one WITHOUT the runtime.

Division of labour (no duplication):
- The **transport** already exists in litatoli: ``litatoli export-attestations``
  emits in-toto v1 Statements wrapped in signed DSSE envelopes (checkable by
  cosign), and ``verify-chain`` proves chain continuity. That layer signs and
  moves bytes.
- **This module is the CONTRACT layer on top.** It shapes a run as a standard
  in-toto Statement whose predicate carries the canonical assurance fields
  (docs/EVIDENCE-CONTRACT.md), and it **re-derives** each assertion's class so a
  third party can reject an over-claim from the statement alone — without our
  sandbox, using the very same rule the producer was held to.

Signature verification stays with cosign/litatoli; this verifies *semantics*.
"""

from __future__ import annotations

import json
from dataclasses import dataclass, field
from typing import List, Optional, Sequence

from .evidence import (
    Assertion,
    ContractViolation,
    CertificationSubject,
    EnforcementStatus,
    OBSERVATION_UNAVAILABLE,
    ObservationMode,
    SourceIdentity,
    Subject,
    WitnessStatus,
    derive_assurance_class,
)
from .posture import BOUNDARIES, probe_is_decisive
from .witness import receipt_is_independent

STATEMENT_TYPE = "https://in-toto.io/Statement/v1"
PREDICATE_RUNTIME_ENFORCEMENT = "https://nazelo.dev/attestations/runtime-enforcement/v1"

_RANK = {"imported": 0, "observed": 1, "enforced": 2, "attested": 3}


def _normalize_digest(digest: str) -> str:
    """Lowercase the hex part of an ``algo:hex`` digest — the same normalisation
    the in-toto subject applies, so the committing and verifying sides agree."""
    if ":" in digest:
        algo, hexpart = digest.split(":", 1)
        return f"{algo}:{hexpart.lower()}"
    return digest.lower()


def _blake3_subject(name: str, digest: str) -> dict:
    hexpart = digest.split(":", 1)[1] if ":" in digest else digest
    return {"name": name, "digest": {"blake3": hexpart.lower()}}


def normalize_run_conditions(conditions: dict) -> dict:
    """The certified conditions a run's witness commits to, with digest fields
    normalised to lowercase hex so both sides agree."""
    norm = dict(conditions)
    for k in ("artifact_digest", "policy_digest"):
        if norm.get(k):
            norm[k] = _normalize_digest(norm[k])
    return norm


def statement_binding(statement: dict) -> str:
    """The value the witness commits to for an attested run: a digest of the
    WHOLE statement with the witness_receipt field stripped (it is inserted after
    signing). Binding everything — subject, ceiling, run conditions, every
    assertion and its prose — closes the receipt-reuse class for all fields at
    once, instead of enumerating the material ones (which reopened a gap three
    times). Any change to any field breaks the binding."""
    import copy
    import hashlib
    s = copy.deepcopy(statement)
    if isinstance(s.get("predicate"), dict):
        s["predicate"]["witness_receipt"] = None
    canonical = json.dumps(s, sort_keys=True, separators=(",", ":")).encode()
    return "binding:v2:" + hashlib.sha256(canonical).hexdigest()


def binding_head(chain_head: str, run_conditions: dict) -> str:
    """The value the witness commits to for an attested run: it BINDS the sealed
    evidence chain head to the run's CERTIFIED CONDITIONS — the artifact, the
    policy, the posture profile and the backend. Committing to the bare chain
    head, or to the artifact alone, lets a real receipt be reused under a
    different artifact OR a different policy (both proved by exploit); binding the
    whole tuple ties the anchor to exactly what ran, under which rules, where."""
    import hashlib
    canonical = json.dumps(
        {"chain_head": chain_head,
         "conditions": normalize_run_conditions(run_conditions)},
        sort_keys=True, separators=(",", ":")).encode()
    return "binding:v1:" + hashlib.sha256(canonical).hexdigest()


def _assertion_json(a: Assertion) -> dict:
    return {
        "assertion_type": a.assertion_type,
        "version": a.version,
        "run_id": a.subject.run_id,
        "source": a.source_identity.component,
        "observation_mode": a.observation_mode.value,
        "assurance_class": a.assurance_class.value if a.assurance_class else None,
        "completeness_scope": a.completeness_scope,
        "enforcement_status": a.enforcement_status.value,
        "witness_status": str(a.witness_status),
        "policy_digest": a.policy_digest,
        "artifact_digest": a.artifact_digest or a.subject.artifact_digest,
        # Carried so a third party can re-apply the transversal rule and pin the
        # actual-config digest — the proof must defend itself, not trust the
        # producer's ceiling.
        "observation_status": a.observation_status,
        "config_digest": a.config_digest,
    }


def _first_artifact(assertions: Sequence[Assertion]) -> Optional[str]:
    for a in assertions:
        d = a.artifact_digest or a.subject.artifact_digest
        if d:
            return d
    return None


def runtime_enforcement_statement(
    *,
    run_id: str,
    assertions: Sequence[Assertion],
    assurance_ceiling: Optional[str],
    witness_status: str,
    certification: Optional[CertificationSubject] = None,
    chain_head: Optional[str] = None,
    witness_receipt: Optional[dict] = None,
    run_conditions: Optional[dict] = None,
    workload_status: Optional[str] = None,
    adversarial: Optional[dict] = None,
    chain_span: Optional[dict] = None,
) -> dict:
    """Build the in-toto Statement for a run. Fail-closed: an attestation must
    bind to an ``artifact_digest`` (you cannot attest a run about nothing).

    The witness ``receipt`` is embedded IN the statement (and thus covered by the
    DSSE signature), so the ``attested`` claim travels with the proof that backs
    it: a third party re-verifies the receipt against a log key IT pins, rather
    than trusting the ``witness_status`` string. ``chain_head`` is the head the
    receipt commits to, carried so the verifier can bind the two.

    ``workload_status`` says whether the program that ran was checked against
    the permit (``verified``) or not (``not-checked``). Left out of the predicate
    when the caller has nothing to say, so older statements keep their shape;
    an ``attested`` ceiling without ``verified`` is refused by the verifier."""
    artifact = certification.artifact_digest if certification else _first_artifact(assertions)
    if not artifact:
        raise ContractViolation(
            "runtime-enforcement attestation requires an artifact_digest to bind to"
        )

    subjects = [_blake3_subject("artifact", artifact)]
    binding = None
    if certification is not None:
        subjects.append(_blake3_subject("policy", certification.policy_digest))
        binding = {
            "artifact_digest": certification.artifact_digest,
            "policy_digest": certification.policy_digest,
            "posture_profile": certification.posture_profile,
            "backend": certification.backend,
        }

    predicate = {
        "run_id": run_id,
        "assurance_ceiling": assurance_ceiling,
        "witness_status": witness_status,
        "chain_head": chain_head,
        "run_conditions": run_conditions,
        "witness_receipt": witness_receipt,
        "binding": binding,
        "assertions": [_assertion_json(a) for a in assertions],
    }
    if workload_status is not None:
        predicate["workload_status"] = workload_status
    if adversarial is not None:
        # The adversarial suite: its verdict and, per probe, the run it ran
        # under. Left out when none ran, so other statements keep their shape.
        predicate["adversarial"] = adversarial
    if chain_span is not None:
        # Where the run sits in its chain: its first record (sealed before the
        # command started) and its last. ``chain_head`` alone names only the
        # end, and a chain the command emptied and restarted ends correctly
        # too — what it lacks is the beginning.
        predicate["chain_span"] = dict(chain_span)
    return {
        "_type": STATEMENT_TYPE,
        "subject": subjects,
        "predicateType": PREDICATE_RUNTIME_ENFORCEMENT,
        "predicate": predicate,
    }


@dataclass
class VerifyResult:
    ok: bool
    ceiling: Optional[str]
    problems: List[str] = field(default_factory=list)


def _assertion_from_json(aj: dict) -> Assertion:
    return Assertion(
        assertion_type=aj["assertion_type"],
        version=int(aj.get("version", 1)),
        subject=Subject(run_id=aj.get("run_id", "")),
        source_identity=SourceIdentity(component=aj.get("source", "")),
        observation_mode=ObservationMode(aj["observation_mode"]),
        completeness_scope=aj.get("completeness_scope", "none"),
        enforcement_status=EnforcementStatus(aj["enforcement_status"]),
        witness_status=WitnessStatus.parse(aj.get("witness_status", "none")),
        observation_status=aj.get("observation_status"),
        config_digest=aj.get("config_digest"),
    )


#: The event, sealed in the MAIN run, that names each adversarial probe's own
#: run and what it showed — how a reader ties a probe's lifecycle to the run
#: it tests. Here, not in the adversarial module, so a reader of receipts can
#: use it without importing the sandbox.
PROBE_EVENT = "nazelo.adversarial.probe"

#: How far a probe got. ``not_started``: its backend could not be built, no
#: sandbox exists. ``setup_failed``: its sandbox was begun — it may have
#: sealed ``sandbox.create`` — and its setup failed before the probe printed
#: anything. ``ran``: it ran and printed its verdict. A statement that names
#: no stage is read off ``started``.
STAGE_NOT_STARTED = "not_started"
STAGE_SETUP_FAILED = "setup_failed"
STAGE_RAN = "ran"
PROBE_STAGES = (STAGE_NOT_STARTED, STAGE_SETUP_FAILED, STAGE_RAN)

_OPTIONAL_STR = (str, type(None))
_ASSERTION_REQUIRED = ("assertion_type", "observation_mode", "enforcement_status", "run_id")
_ASSERTION_OPTIONAL_STR = ("source", "assurance_class", "completeness_scope",
                           "witness_status", "policy_digest", "artifact_digest",
                           "observation_status", "config_digest")
_PREDICATE_OPTIONAL = {"assurance_ceiling": _OPTIONAL_STR, "witness_status": _OPTIONAL_STR,
                       "chain_head": _OPTIONAL_STR, "workload_status": _OPTIONAL_STR,
                       "run_conditions": (dict, type(None)),
                       "witness_receipt": (dict, type(None)),
                       "binding": (dict, type(None)), "adversarial": (dict, type(None)),
                       "chain_span": (dict, type(None))}
_PROBE_FIELDS = {"probe": str, "probe_run_id": str, "boundary": str,
                 "decisive": bool, "outcome": str}
_PROBE_OPTIONAL = {"started": bool, "stage": str, "sealed": bool, "blocked_by": str}
#: What a probe the guest could not read as a refusal was settled on: a drop the
#: enforcer sealed for its destination, the VMM resetting a vsock connection, a
#: host resource absent from a microVM guest.
PROBE_BLOCKED_BY = frozenset({"enforcer_drop", "vmm_reset", "absent_in_guest"})


def statement_shape_problems(statement) -> List[str]:
    """What is malformed in *statement*, before anything in it is read.

    Every field the verifier and the receipt reader dereference is checked
    for presence and type here, so a statement shaped otherwise — however well
    signed — is refused in words, never by an exception halfway through.
    Empty when the shape is sound."""
    if not isinstance(statement, dict):
        return ["malformed: the statement is not an object"]
    problems: List[str] = []
    subjects = statement.get("subject")
    if not isinstance(subjects, list):
        problems.append("malformed: subject is not a list")
    else:
        for i, sub in enumerate(subjects):
            if not (isinstance(sub, dict) and isinstance(sub.get("name"), str)
                    and isinstance(sub.get("digest"), dict)
                    and all(isinstance(k, str) and isinstance(v, str)
                            for k, v in sub["digest"].items())):
                problems.append(f"malformed: subject[{i}] needs a name and a digest map")
    pred = statement.get("predicate")
    if not isinstance(pred, dict):
        return problems + ["malformed: predicate is not an object"]
    if not (isinstance(pred.get("run_id"), str) and pred["run_id"]):
        problems.append("malformed: predicate.run_id is not a non-empty string")
    for key, types in _PREDICATE_OPTIONAL.items():
        if key in pred and not isinstance(pred[key], types):
            problems.append(f"malformed: predicate.{key} has the wrong type")
    assertions = pred.get("assertions")
    if not isinstance(assertions, list):
        problems.append("malformed: predicate.assertions is not a list")
        assertions = []
    for i, aj in enumerate(assertions):
        if not isinstance(aj, dict):
            problems.append(f"malformed: assertions[{i}] is not an object")
            continue
        for key in _ASSERTION_REQUIRED:
            if not (isinstance(aj.get(key), str) and aj[key]):
                problems.append(f"malformed: assertions[{i}].{key} is missing or not a string")
        for key in _ASSERTION_OPTIONAL_STR:
            if key in aj and not isinstance(aj[key], _OPTIONAL_STR):
                problems.append(f"malformed: assertions[{i}].{key} has the wrong type")
        if "version" in aj and not (isinstance(aj["version"], int)
                                    and not isinstance(aj["version"], bool)):
            problems.append(f"malformed: assertions[{i}].version is not an integer")
    adversarial = pred.get("adversarial")
    if isinstance(adversarial, dict):
        if not isinstance(adversarial.get("passed"), bool):
            problems.append("malformed: adversarial.passed is not a boolean")
        probes = adversarial.get("probes")
        if not isinstance(probes, list):
            problems.append("malformed: adversarial.probes is not a list")
        else:
            for i, pr in enumerate(probes):
                if not (isinstance(pr, dict) and all(
                        isinstance(pr.get(k), t) for k, t in _PROBE_FIELDS.items())
                        and all(isinstance(pr[k], t) for k, t in _PROBE_OPTIONAL.items()
                                if k in pr)):
                    problems.append(f"malformed: adversarial.probes[{i}] lacks a field")
                elif pr.get("stage", STAGE_RAN) not in PROBE_STAGES or (
                        "stage" in pr and "started" in pr
                        and pr["started"] != (pr["stage"] != STAGE_NOT_STARTED)):
                    problems.append(f"malformed: adversarial.probes[{i}] has an unknown "
                                    "stage, or one its started flag contradicts")
                elif "blocked_by" in pr and (pr["blocked_by"] not in PROBE_BLOCKED_BY
                                             or pr["outcome"] != "blocked"):
                    problems.append(f"malformed: adversarial.probes[{i}] names a basis "
                                    "for a block that is unknown, or on no block")
    return problems


def _norm_digest(value: Optional[str]) -> Optional[str]:
    if not value:
        return None
    return value if ":" in value else f"blake3:{value}"


def _membership_problems(statement: dict) -> List[str]:
    """Every assertion must be about THIS run and THIS artifact and policy: an
    assertion naming another run, or other digests, is someone else's claim
    carried along, and no class derived from it may count here."""
    pred = statement["predicate"]
    run_id = pred["run_id"]
    artifact = _norm_digest(_subject_artifact(statement))
    policy = None
    for sub in statement.get("subject", []):
        if sub.get("name") == "policy":
            policy = _norm_digest(sub["digest"].get("blake3")
                                  or next(iter(sub["digest"].values()), None))
    if policy is None:
        policy = _norm_digest((pred.get("run_conditions") or {}).get("policy_digest"))
    problems = []
    for aj in pred["assertions"]:
        kind = aj["assertion_type"]
        if aj["run_id"] != run_id:
            problems.append(f"{kind}: names run {aj['run_id']!r}, not this run's {run_id!r}")
        if aj.get("artifact_digest") and _norm_digest(aj["artifact_digest"]) != artifact:
            problems.append(f"{kind}: is about another artifact than the statement's")
        if aj.get("policy_digest") and _norm_digest(aj["policy_digest"]) != policy:
            problems.append(f"{kind}: names another policy than the statement's")
    return problems


def adversarial_problems(pred: dict, backend: Optional[str] = None) -> List[str]:
    """Why the statement's adversarial proof does not carry ``attested``.

    The verdict is re-derived from the probes, never read off ``passed`` — nor
    off each probe's ``decisive`` flag: which probes decide is derived here from
    the probe's boundary and the backend (*backend*, the verified one when the
    caller has it, else the statement's ``run_conditions.backend``). At least
    one decisive probe, every decisive one blocked, every probe run to its
    end with its record sealed, and each run under its own run, distinct from
    this one and correlated to it."""
    adversarial = pred.get("adversarial")
    if not isinstance(adversarial, dict):
        return ["ceiling 'attested' without an adversarial proof"]
    probes = adversarial.get("probes") or []
    backend = backend or (pred.get("run_conditions") or {}).get("backend") or ""
    problems = []
    for p in probes:
        if p.get("boundary") not in BOUNDARIES:
            problems.append(f"probe {p.get('probe')!r}: unknown boundary {p.get('boundary')!r}")
        elif p.get("decisive") != probe_is_decisive(p["boundary"], backend):
            problems.append(f"probe {p.get('probe')!r}: says decisive={p.get('decisive')} "
                            f"on {backend!r}, where its boundary is "
                            f"{'' if probe_is_decisive(p['boundary'], backend) else 'not '}"
                            "decisive")
        if p.get("started") is False:
            problems.append(f"probe {p.get('probe')!r} never started")
        elif p.get("stage", STAGE_RAN) != STAGE_RAN:
            problems.append(f"probe {p.get('probe')!r} did not get past its setup")
        if p.get("sealed") is False:
            problems.append(f"probe {p.get('probe')!r}: its record could not be sealed")
    decisive = [p for p in probes if p.get("boundary") in BOUNDARIES
                and probe_is_decisive(p["boundary"], backend)]
    if not decisive:
        problems.append("the adversarial proof ran no decisive probe")
    if any(p.get("outcome") != "blocked" for p in decisive):
        problems.append("a decisive adversarial probe was not blocked")
    if adversarial.get("passed") is not True:
        problems.append("the adversarial suite did not pass")
    run_id = pred.get("run_id")
    own = [p.get("probe_run_id") for p in probes]
    if any(not r or r == run_id or not str(r).startswith(f"{run_id}.probe-") for r in own):
        problems.append("an adversarial probe did not run under its own, correlated run")
    if len(set(own)) != len(own):
        problems.append("two adversarial probes share a run")
    return problems


def verify_runtime_enforcement(
    statement: dict,
    *,
    require_binding: bool = True,
    trusted_witness_key: Optional[str] = None,
) -> VerifyResult:
    """Third-party check of the CONTRACT (not the signature — cosign/litatoli do
    that). Re-derives every assertion's class with the same rule the producer
    was held to; a claimed class above the derived one, a ceiling above the
    strongest derived class, or a missing cert->deploy binding all FAIL. Pure
    statement-in: no runtime.

    An ``attested`` ceiling is now PROVED, not trusted: the statement must embed a
    witness receipt, and it must re-verify against ``trusted_witness_key`` — the
    log/TSA/registry key the RELYING PARTY pins (never a key read from the
    statement). Absent receipt, absent pinned key, or a receipt that does not
    verify all cap the run below Attested (fail-closed). Without a pinned key the
    non-attested contract checks still run.

    The statement's shape is checked first (:func:`statement_shape_problems`):
    a malformed one is refused before any of it is read. Every assertion must
    then name this run and the statement's artifact and policy. ``attested``
    also needs the adversarial proof re-derived from its probes
    (:func:`adversarial_problems`), the ``posture.isolation`` it attacked and
    the ``posture.adversarial`` it yields — both this run's — and an
    enforcement observation: an assertion the enforcer made, not a posture."""
    shape = statement_shape_problems(statement)
    if shape:
        return VerifyResult(ok=False, ceiling=None, problems=shape)
    problems: List[str] = _membership_problems(statement)
    if statement.get("_type") != STATEMENT_TYPE:
        problems.append("not an in-toto v1 Statement")
    if statement.get("predicateType") != PREDICATE_RUNTIME_ENFORCEMENT:
        problems.append("wrong predicateType for runtime-enforcement")

    pred = statement.get("predicate") or {}
    ajs = pred.get("assertions", [])
    posture_present = any(str(a.get("assertion_type", "")).startswith("posture.") for a in ajs)

    max_rank = -1
    for aj in ajs:
        try:
            a = _assertion_from_json(aj)
            derived = derive_assurance_class(a, posture_present=posture_present)
        except (KeyError, ValueError, ContractViolation) as exc:
            problems.append(f"{aj.get('assertion_type', '?')}: unverifiable ({exc})")
            continue
        claimed = aj.get("assurance_class")
        if claimed and _RANK.get(claimed, 99) > _RANK[derived.value]:
            problems.append(
                f"{a.assertion_type}: claims '{claimed}' but facts derive "
                f"'{derived.value}' (over-claim)"
            )
        max_rank = max(max_rank, _RANK[derived.value])

    ceiling = pred.get("assurance_ceiling")
    if ceiling and max_rank >= 0 and _RANK.get(ceiling, 99) > max_rank:
        problems.append(f"ceiling '{ceiling}' exceeds the strongest derived assertion class")
    if ceiling == "attested" and not str(pred.get("witness_status", "")).startswith("external:"):
        problems.append("ceiling 'attested' without an external witness")
    # The strongest claim names the program it is about: the run recomputed the
    # workload's digests and they matched the signed permit. Absent or anything
    # else, the claim is about a program nobody identified.
    # The strongest claim rests on a proof that the boundary held, and on the
    # enforcer having observed this run — not on a posture alone.
    if ceiling == "attested":
        problems.extend(adversarial_problems(pred))
        if not any(a["assertion_type"] == "posture.adversarial" for a in ajs):
            problems.append("ceiling 'attested' without a posture.adversarial assertion")
        # The posture the proof attacked: without it there is no declared
        # boundary for the suite to have tested.
        if not any(a["assertion_type"] == "posture.isolation" for a in ajs):
            problems.append("ceiling 'attested' without a posture.isolation assertion")
        if not any(not a["assertion_type"].startswith("posture.")
                   and a.get("observation_mode") == "enforced"
                   and a.get("enforcement_status") == "enforced"
                   and a.get("observation_status") != OBSERVATION_UNAVAILABLE
                   for a in ajs):
            problems.append("ceiling 'attested' without an enforcement observation")
    if ceiling == "attested" and pred.get("workload_status") != "verified":
        problems.append(
            "ceiling 'attested' without workload_status 'verified' — the program "
            "that ran was not checked against the permit")
    # Transversal rule, re-applied by the verifier: an 'attested' ceiling is
    # impossible if any assertion reports its enforcer evidence was unreadable.
    if ceiling == "attested" and any(
        a.get("observation_status") == OBSERVATION_UNAVAILABLE for a in ajs
    ):
        problems.append(
            "ceiling 'attested' with an assertion whose observation_status is "
            "'unavailable' — an incomplete observation cannot reach Attested"
        )
    # The attested claim must be PROVED: an embedded receipt that re-verifies
    # against a pinned key, not a witness_status string the producer wrote.
    if ceiling == "attested":
        receipt = pred.get("witness_receipt")
        if not receipt:
            problems.append(
                "ceiling 'attested' without an embedded witness receipt — the "
                "claim carries no proof (fail-closed)")
        elif not receipt_is_independent(receipt):
            # A FileWitness receipt verifies, and proves only that a key on the
            # producer's host signed: no evidence of an external witness.
            problems.append(
                "ceiling 'attested' on a local witness receipt — its key is held "
                "by the producer, so it is not an external witness")
        elif trusted_witness_key is None:
            problems.append(
                "ceiling 'attested' but no trusted witness key supplied to verify "
                "the receipt — cannot confirm the anchor (fail-closed)")
        else:
            # The receipt must commit to a digest of the WHOLE statement (this
            # binds every field — subject, conditions, every assertion and its
            # prose — so a receipt cannot be reused under any altered claim).
            expected = statement_binding(statement)
            if not _verify_embedded_receipt(
                    receipt, expected_head=expected, trusted_key=trusted_witness_key):
                problems.append(
                    "the embedded witness receipt does not verify against the "
                    "trusted key for this statement — 'attested' refused")

    if require_binding and not pred.get("binding"):
        problems.append("no certification->deployment binding present")

    return VerifyResult(ok=not problems, ceiling=ceiling, problems=problems)


def _subject_artifact(statement: dict) -> Optional[str]:
    """The artifact digest the statement is about, as ``blake3:<hex>`` — read from
    the in-toto subject named "artifact". This is what the receipt is bound to."""
    for s in statement.get("subject", []):
        if s.get("name") == "artifact":
            blake3 = (s.get("digest") or {}).get("blake3")
            if blake3:
                return f"blake3:{blake3}"
    return None


def _verify_embedded_receipt(receipt: dict, *, expected_head, trusted_key: str) -> bool:
    """Re-verify an embedded witness receipt against a pinned key, dispatched by
    its kind. Fail-closed: an unknown kind, a missing head, or any verification
    error is ``False``. The strength is that ``trusted_key`` is the relying
    party's pin — never taken from the statement."""
    if not expected_head or not isinstance(receipt, dict):
        return False
    kind = receipt.get("kind")
    try:
        if kind == "transparency-log":
            from .witness import TransparencyReceipt, verify_transparency_receipt
            return verify_transparency_receipt(
                TransparencyReceipt(**receipt), expected_head=expected_head,
                log_public_key_pem=trusted_key)
        if kind == "scitt":
            from .witness_scitt import ScittReceipt, verify_scitt_receipt
            return verify_scitt_receipt(
                ScittReceipt(**receipt), expected_head=expected_head,
                ts_public_key_pem=trusted_key)
        if kind == "rfc3161-tsa":
            from .witness_tsa import TsaReceipt, verify_tsa_receipt
            return verify_tsa_receipt(
                TsaReceipt(**receipt), expected_head=expected_head,
                trusted_tsa_cert_pem=trusted_key)
        if kind == "internal-ledger":
            from .witness_ledger import LedgerReceipt, verify_ledger_receipt
            return verify_ledger_receipt(
                LedgerReceipt(**receipt), expected_head=expected_head,
                ledger_public_key_pem=trusted_key)
        # A self-signed FileWitness receipt has no "kind"; the pinned key is the
        # witness's hex public key. It proves a real signature by the pinned key —
        # closing the forgery — though the key being the producer's own is why a
        # transparency log is the stronger anchor.
        if kind is None and "witness_pubkey" in receipt:
            from .witness import Receipt, verify_receipt
            return verify_receipt(
                Receipt(**receipt), expected_head=expected_head,
                expected_witness_pubkey=trusted_key)
    except (TypeError, ValueError, KeyError):
        return False
    return False
