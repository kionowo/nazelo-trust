"""The naZelo Trust run: one command, one run_id, optional Litatoli seal.

naZelo Trust wires the engines that were built to work together, and stamps a
single ``run_id`` onto everything so one key joins the whole story of a run
(ADR-0005). The intended stack is three bricks:

- **Z**elo    : runs the command in an isolated sandbox,
- **P**imaTika: DECIDES what the command may send out, from a signed permit,
- **L**itatoli: seals what happened into a signed, chain-linked evidence log.

Two ways to run:

- **Raw (no permit).** ``--allow`` rules are enforced by **naZelo's own eBPF filter**
  at L3/L4 (IP/port). No policy engine decides; this is naZelo isolation + Litatoli
  sealing only. A deny-all default run (no ``--allow``) needs no privilege.
- **Three bricks (with a signed permit).** ``PimatikaEnforcer`` loads+verifies the
  permit and DECIDES each egress intent semantically (target, purpose, data_class,
  method, payload) — sealing a signed ``EGRESS_ALLOWED``/``EGRESS_DENIED`` with a
  reason the eBPF layer could never produce (``PURPOSE_MISMATCH``, …). The
  ALLOWED targets are projected into naZelo's eBPF filter, so **PimaTika decides,
  naZelo enforces, Litatoli seals** — one ``run_id``, one chain, one ``permit_digest``.

This is deliberately *not* a pluggable framework. It is the tuned integration of
these bricks, sealed by default unless the caller explicitly requests no seal.

naZelo is the integration seam: it already carries the Litatoli recorder and its
own egress controller. naZelo Trust's job over raw ``nazelo run`` is to turn them ON
by default — ``nazelo run`` seals nothing (a ``NullEvidenceRecorder``); naZelo Trust
seals runs into a Litatoli chain by default and refuses to pretend when it cannot; explicit no-seal runs remain unsealed.
"""
from __future__ import annotations

import dataclasses

import json
import os
import re
import shutil
import subprocess
import uuid
from dataclasses import dataclass, field
from pathlib import Path
from typing import Optional

# All three bricks are reached through naZelo's public seams.
from nazelo.protocols import ExecutionRequest, entry_persisted
from nazelo.recorders.litatoli import LitatoliEvidenceRecorder


from .evidence import (
    Assertion,
    AssuranceClass,
    CertificationSubject,
    EnforcementStatus,
    OBSERVATION_UNAVAILABLE,
    ObservationMode,
    SourceIdentity,
    Subject,
    WitnessStatus,
    admits,
    validate,
)
from .admission import admission_assertion
from .intoto import binding_head, runtime_enforcement_statement, statement_binding
from .posture import (
    ATTESTED_GRADE_BACKENDS,
    capture_posture,
    posture_assertion,
    posture_runtime_config_assertion,
)
from .adversarial import run_adversarial
from .witness import HeadRecord
from nazelo.tokens import issue_token, new_execution_profile

from . import presets

#: Overrides where naZelo Trust keeps its per-user state (the default chains).
STATE_DIR_ENV = "NAZELO_TRUST_STATE_DIR"


def state_dir() -> Path:
    """Where naZelo Trust keeps what belongs to the user and not to a project.

    ``$NAZELO_TRUST_STATE_DIR``, else ``$XDG_STATE_HOME/nazelo-trust``, else
    ``~/.local/state/nazelo-trust``. Never the workspace: that is the one
    directory every preset hands the workload."""
    explicit = os.environ.get(STATE_DIR_ENV)
    if explicit:
        return Path(explicit).expanduser()
    xdg = os.environ.get("XDG_STATE_HOME")
    base = Path(xdg).expanduser() if xdg else Path.home() / ".local" / "state"
    return base / "nazelo-trust"


def default_evidence_log(workspace: Path) -> Path:
    """The chain a run in *workspace* seals into when none is named.

    It used to be ``.nazelo-trust/evidence/chain.jsonl`` INSIDE the workspace,
    which ``dev`` and ``ci`` mount read-write: a workload ran ``rm`` on it, the
    chain restarted at seq 1 without the records written before the command
    started (the profile, the PimaTika decisions, the workload check), and the
    verifier said OK. The chain now lives in the user's state directory, one
    per workspace so separate projects do not interleave in one log, and named
    so a person can tell which project a chain belongs to."""
    import hashlib

    ws = Path(workspace).resolve()
    tag = hashlib.sha256(str(ws).encode()).hexdigest()[:12]
    slug = "".join(c if c.isalnum() or c in "-_." else "_" for c in ws.name)[:40] or "root"
    return state_dir() / "evidence" / f"{slug}-{tag}" / "chain.jsonl"


#: What a caller-supplied run id may be: a CI job id, a ticket, a uuid. It is
#: the key every record of the run is found by, printed on one line and used
#: in paths and probe ids (``<run_id>.probe-1``), so no whitespace, no newline,
#: no path separator.
_RUN_ID_RE = re.compile(r"[A-Za-z0-9][A-Za-z0-9._:@+-]{0,127}")


def _validate_run_id(run_id: str) -> None:
    """Refuse a malformed caller-supplied run id before execution."""
    if not isinstance(run_id, str) or not _RUN_ID_RE.fullmatch(run_id):
        raise TrustError(
            f"--run-id {run_id!r} is not a run id: 1 to 128 characters, letters, "
            "digits and . _ : @ + -, starting with a letter or digit. Nothing ran.")


def _check_run_id(run_id: str, evidence_log: Path) -> None:
    """Refuse a run id that already names a run in this chain.

    Both were accepted: an empty id fell back to a generated one without a
    word, an id with a newline split the run's one-line summary, and a second
    run under an id already in the chain merged into the first — ``report
    --run-id`` then showed two runs as one, each run's records read as the
    other's."""
    _validate_run_id(run_id)
    for entry in _read_entries(evidence_log):
        rid = _entry_run_id(entry)
        if rid == run_id or (isinstance(rid, str) and rid.startswith(run_id + ".probe-")):
            raise TrustError(
                f"--run-id {run_id!r} already names a run in {evidence_log}: a run id "
                "is the key to ONE run's records, and a second run under it would "
                "read as the same run. Use a new id. Nothing ran.")


def _backend_unavailable_reason(backend) -> str:
    """Why *backend* says it cannot run here, in the words that measured it.

    A backend may name its own reason (``unavailable_reason()``); the bwrap
    backends answer through naZelo's launcher probe; anything else is said
    to be unavailable without a guess at the cause."""
    own = getattr(backend, "unavailable_reason", None)
    if callable(own):
        try:
            reason = own()
            if reason:
                return str(reason)
        except Exception:  # noqa: BLE001 — fall through to the probe
            pass
    import platform

    if platform.system() != "Linux":
        return f"it needs Linux, and this is {platform.system()}"
    try:
        from nazelo.backends import fs_launcher_status
        usable, reason = fs_launcher_status()
    except Exception as exc:  # noqa: BLE001
        return f"its availability could not be measured ({type(exc).__name__}: {exc})"
    if not usable:
        return reason
    return "its runtime (gVisor runsc, a microVM, or its kernel features) is not usable here"


def _workload_writable(profile, workspace: Path) -> list:
    """The host paths a workload under *profile* can write: the workspace when
    it is granted ``fs:write:workspace``, and every explicit ``fs:write:<path>``.

    Read from the capabilities the sandbox enforces, so a permit that narrows
    the filesystem narrows this list with it."""
    out = []
    for cap in profile.capabilities:
        if cap == "fs:write:workspace":
            out.append(Path(workspace).resolve())
        elif cap.startswith("fs:write:"):
            out.append(Path(cap[len("fs:write:"):]).resolve())
    return out


def _refuse_chain_under(evidence_log: Path, paths, why: str) -> None:
    """Refuse a chain the workload could rewrite.

    The chain is the run's proof about the workload, and a proof its subject
    can edit proves nothing: the workload deletes it, or appends an unsigned
    line that reads as an enforcer's record. Both sides are resolved, so a
    symlink into the workspace is caught as well as a relative path."""
    log = Path(evidence_log).resolve()
    for p in paths:
        p = Path(p).resolve()
        if log == p or p in log.parents:
            raise TrustError(
                f"the evidence chain {evidence_log} is under {p}, which {why}: the "
                "workload could delete or rewrite its own record. Pass an "
                "--evidence-log outside it, or leave it unset for the default in "
                f"{state_dir()}. Nothing ran.")

# The preset picks the naZelo isolation tier and its base filesystem grants. It
# does NOT grant egress — egress is a policy decision made only by --allow rules,
# so a default run needs no privilege (a network namespace, and thus
# CAP_SYS_ADMIN, is set up only when egress is actually allowed). Default policy
# is therefore deny-all: no network. ``untrusted`` is also read-only.



class TrustError(RuntimeError):
    """A naZelo Trust run could not be set up (never raised for a non-zero exit)."""


class WitnessError(TrustError):
    """The run ran and its chain is sealed, and the external anchor it asked for
    failed: the witness could not be reached, refused, or answered with a
    receipt that does not verify.

    No statement is written: one that claimed the anchor would be a lie, and
    one without it is not what was asked for. ``result`` is the sealed run, with
    no witness claimed, so its chain head can be anchored again later. The
    command exits 5 — not 2 (refused before running) and not 3 (not sealed)."""

    def __init__(self, message: str, *, result: "TrustResult"):
        super().__init__(message)
        self.result = result


def _ensure_signing_key() -> None:
    """Make sure naZelo has a capability-token signing key.

    naZelo deliberately has no random fallback — a stable key must be shared when
    tokens issued by one process are verified by another. In naZelo Trust the
    issuer and the executor are the SAME process, so an ephemeral key is both
    correct and safe: the token never leaves this run. A deployment that splits
    issuance from execution sets ``NAZELO_SIGNING_KEY`` and we honour it.
    """
    if os.environ.get("NAZELO_SIGNING_KEY"):
        return
    from nazelo import tokens

    try:
        tokens._get_signing_key()  # already installed (env, a prior run, tests)
        return
    except RuntimeError:
        import secrets

        tokens.set_signing_key(secrets.token_bytes(32))


@dataclass
class TrustResult:
    """The outcome of one naZelo Trust run.

    ``sealed`` answers the only question an assessor asks first: did the
    evidence actually make it into the signed chain, or is this a green result
    that established nothing? A run whose command passed but whose evidence
    could not be sealed is NOT a trustworthy pass.
    """

    run_id: str
    exit_code: int
    stdout: str
    stderr: str
    backend: str
    verified: bool
    sealed: bool
    egress_governed: bool
    evidence_log: Optional[Path]
    # PimaTika brick — populated only when a permit drives the run.
    policy_engine: str = "none"          # "pimatika" | "none"
    permit_digest: Optional[str] = None
    decisions: tuple[dict, ...] = ()     # [{target, allowed, reason, purpose}]
    # The sealed chain's head (last entry's blake3 signature). Pin it with
    # `verify-chain --expected-head` to detect entries cut from the END — which
    # a plain verify cannot see.
    chain_head: Optional[str] = None
    # Attested-class inputs (all fail-closed): a proven workload-scoped posture
    # on an Attested-grade backend, and an external witness receipt.
    posture_attested: bool = False
    witness_id: Optional[str] = None
    # Whether that witness is operated by someone other than the producer (a
    # transparency log, a TSA, a customer registry). A FileWitness is not: its
    # key sits on this host.
    witness_independent: bool = False
    witness_receipt: Optional[dict] = None
    # The adversarial suite as the statement carries it — verdict and, per
    # probe, the run it ran under — when the run asked to be attested.
    adversarial: Optional[dict] = None
    admission_status: str = "not-required"  # not-required | admitted | refused
    # Whether what ran is what the permit signed: "verified" (its digests were
    # recomputed and matched) or "not-checked" (no permit, nothing to compare
    # with). A permit run that cannot be verified does not run.
    workload_status: str = "not-checked"
    # Transversal rule: enforcement may hold while its own evidence is unreadable
    # (the enforcer's drop counter could not be read). Such a run stays enforced
    # but must never reach Attested — an incomplete observation is not the
    # strongest proof. True unless the sealed chain says otherwise.
    egress_evidence_available: bool = True
    # The events whose entry did not reach the chain — a recorder told not to
    # fail closed goes on without them. Any one keeps the run below Attested:
    # the proof is the chain, and it is missing a record.
    evidence_lost: tuple[str, ...] = ()
    # Where this run's records sit in the chain, once litatoli has verified it:
    # ``{first_seq, first_entry, last_seq}`` — the run's first record (written
    # before the command started) and its last (the sealed marker, whose
    # signature is ``chain_head``). The statement carries it, so a verifier can
    # check the chain it is handed still holds the run from its first record.
    chain_span: Optional[dict] = None
    # Why ``sealed`` is False, in words, when the run itself got that far.
    seal_problem: Optional[str] = None
    # The in-toto statement this run wrote, or None: none is written for a
    # run that is not sealed.
    attestation: Optional[Path] = None
    # Appended to preserve the positional constructor of this public dataclass.
    seal_requested: bool = True
    # Preserve the backend's execution outcome independently of sealing.
    # Appended fields keep the public positional constructor compatible.
    truncated: bool = False
    reason: Optional[str] = None
    verification_status: Optional[str] = None
    runtime_config: Optional[dict] = None

    @property
    def execution_ok(self) -> bool:
        return (self.exit_code == 0 and not self.truncated and not self.reason
                and self.verification_status not in {"failed", "error"})

    @property
    def ok(self) -> bool:
        """The command passed, and any requested Litatoli seal was verified.

        With seal_requested=False this reports execution success only; the
        assurance ceiling remains None because there is no cryptographic record.
        """
        return (self.execution_ok and
                (not self.seal_requested or (self.verified and self.sealed)))

    @property
    def witness_status(self) -> str:
        """An external witness (a replaceable anchor that co-signed the head off
        this host) is what unlocks ``attested``; a witness whose key is held
        here (FileWitness) is a ``local-witness``, and a bare chain head only a
        LOCAL pin (docs/EVIDENCE-CONTRACT.md §6)."""
        if self.witness_id and self.witness_independent:
            return f"external:{self.witness_id}"
        if self.witness_id:
            return f"local-witness:{self.witness_id}"
        return "local-pin" if (self.sealed and self.chain_head) else "none"

    @property
    def assurance_ceiling(self) -> Optional[str]:
        """The strongest assurance class this run substantiates — declared and
        gated, never inferred upward. ``attested`` requires ALL of: sealed +
        enforced egress + a proven workload-scoped posture on an Attested-grade
        backend + an independent external witness (not a FileWitness) + a
        workload whose digests were recomputed
        and matched the permit. Anything missing caps at ``enforced``: proof about a
        program nobody identified is proof about nothing in particular."""
        if not self.sealed:
            return None  # failed seal: no sealed evidence artifact
        if not self.egress_governed:
            return AssuranceClass.OBSERVED.value  # lifecycle sealed, no enforcement
        # Transversal rule: unreadable enforcer evidence caps below Attested.
        if (self.posture_attested and self.witness_id and self.witness_independent
                and self.egress_evidence_available and not self.evidence_lost
                and self.workload_status == "verified"):
            return AssuranceClass.ATTESTED.value
        return AssuranceClass.ENFORCED.value

    def as_dict(self) -> dict:
        return {
            "run_id": self.run_id,
            "exit_code": self.exit_code,
            "stdout": self.stdout,
            "stderr": self.stderr,
            "backend": self.backend,
            "verified": self.verified,
            "sealed": self.sealed,
            "seal_requested": self.seal_requested,
            "execution_ok": self.execution_ok,
            "truncated": self.truncated,
            "reason": self.reason,
            "verification_status": self.verification_status,
            "runtime_config": self.runtime_config,
            "egress_governed": self.egress_governed,
            "evidence_log": str(self.evidence_log) if self.evidence_log else None,
            "policy_engine": self.policy_engine,
            "permit_digest": self.permit_digest,
            "decisions": list(self.decisions),
            "chain_head": self.chain_head,
            "assurance_ceiling": self.assurance_ceiling,
            "witness_status": self.witness_status,
            "posture_attested": self.posture_attested,
            "witness_receipt": self.witness_receipt,
            "adversarial": self.adversarial,
            "admission_status": self.admission_status,
            "workload_status": self.workload_status,
            "evidence_lost": list(self.evidence_lost),
            "chain_span": self.chain_span,
            "seal_problem": self.seal_problem,
            "attestation": str(self.attestation) if self.attestation else None,
        }


def _resolve_litatoli_binary(explicit: Optional[str]) -> Optional[str]:
    """Find the ``litatoli`` binary — the thing that seals and signs the chain.

    explicit arg > ``NAZELO_TRUST_LITATOLI_BINARY`` env > ``LITATOLI_BINARY`` env > PATH.
    Returns ``None`` when nothing is found; the caller decides whether that is
    fatal (it is, by default — see ``fail_closed``).
    """
    return (
        explicit
        or os.environ.get("NAZELO_TRUST_LITATOLI_BINARY")
        or os.environ.get("LITATOLI_BINARY")
        or shutil.which("litatoli")
    )


@dataclass
class TrustRun:
    """A configured naZelo Trust runner. Reusable across runs; each run mints (or
    is handed) its own ``run_id``.

    Args:
        preset: ``native`` / ``dev`` / ``ci`` / ``untrusted`` — the naZelo isolation profile.
        workspace: sandbox working directory (defaults to cwd).
        allow: egress allow-rules (domains, ``port:N``, CIDRs, ``preset:<name>``)
            enforced by naZelo's eBPF filter. Empty = deny-all egress: the command
            runs with no network. A non-empty allow-list turns on kernel egress
            enforcement and REQUIRES the eBPF tooling — the run refuses rather
            than execute unenforced. Ignored when ``permit`` is set (then PimaTika
            decides). This is naZelo's raw network enforcement, without a policy
            engine deciding.
        permit: path to a **signed** permit. When set, this is the three-brick path:
            PimaTika loads+verifies the permit, DECIDES each egress intent (its own
            usage-contracts plus any ``probes``) — sealing a signed
            ``EGRESS_ALLOWED``/``EGRESS_DENIED`` with a reason — and the ALLOWED
            targets are projected into naZelo's eBPF filter, so naZelo enforces
            exactly what PimaTika permitted. Everything shares one ``run_id`` and
            one Litatoli chain.
        code / config / dependencies: the paths about to run, compared with
            the permit's ``workload_identity.code_digest`` / ``config_digest`` /
            ``dependency_digest`` before anything is launched. A difference
            refuses the run. ``permit`` and ``code`` go together: a permit run
            without the code it is about is refused, because nothing would
            say the program that ran is the one the permit describes.
            ``config`` and ``dependencies`` are optional.
        probes: extra egress intents to submit to PimaTika (each a dict with
            ``target``/``purpose``/``data_class``/``method``), used to seal
            DENY decisions for targets outside the permit. Only meaningful with
            ``permit``.
        signing_key_hex: hex signing key for the permit/PimaTika audit; falls back
            to litatoli's key resolution (``LITATOLI_SIGNING_KEY`` / key file).
        evidence_log: where the Litatoli chain is written. ``None`` (the
            default) is :func:`default_evidence_log`, in the user's state
            directory. A path the workload can write is refused.
        litatoli_binary: override the sealing binary (else env / PATH).
        fail_closed: when ``True`` (default) a run that cannot seal reports
            ``sealed=False`` and ``verified=False`` — it never pretends.
        timeout: per-command timeout in seconds.
    """

    preset: str = "native"
    workspace: Path = field(default_factory=Path.cwd)
    allow: tuple[str, ...] = ()
    permit: Optional[Path] = None
    code: Optional[Path] = None
    config: Optional[Path] = None
    dependencies: Optional[Path] = None
    probes: tuple[dict, ...] = ()
    signing_key_hex: Optional[str] = None
    evidence_log: Optional[Path] = None
    litatoli_binary: Optional[str] = None
    fail_closed: bool = True
    timeout: int = 300
    # Optional portable attestation: write the in-toto runtime-enforcement
    # Statement for this run to `intoto_out`. It MUST bind to an artifact, so
    # `artifact_digest` (the workload/image digest the caller is attesting) is
    # required when `intoto_out` is set — fail-closed.
    intoto_out: Optional[Path] = None
    artifact_digest: Optional[str] = None
    # EAT (RFC 9711) posture token — a portable, RATS-readable projection of the
    # statement's posture, signed with the SAME Ed25519 key as the chain. Needs
    # the statement, so it is emitted alongside --intoto.
    eat_out: Optional[Path] = None
    eat_key: Optional[str] = None
    # Non-authoritative OTLP export: the run's key events as OpenTelemetry spans,
    # to a file and/or an OTLP/HTTP collector. Operational only — Litatoli stays
    # the sole evidentiary source; a collector outage never affects the run.
    otlp_out: Optional[Path] = None
    otlp_url: Optional[str] = None
    otlp_disclosure: str = "minimal"
    # Also DSSE-sign the attestation (via `litatoli sign-attestation`) so a third
    # party can verify authenticity with cosign, not just re-check semantics.
    sign_intoto: bool = False
    # Attested path (opt-in, heavier): run the adversarial suite to PROVE the
    # posture, and hand the sealed head to an external witness. Missing either
    # (or a non-MicroVM backend) caps the run at `enforced` — fail-closed.
    attest: bool = False
    witness: Optional[object] = None   # a nazelo_trust.witness.Witness
    # The key the witness's receipt is checked against before the run claims
    # the anchor (PEM, or hex for a FileWitness). Without it, the key the
    # witness presents: a Rekor log's publicKey endpoint, the key a registry
    # returns, the certificate a TSA embeds. A SCITT service presents none
    # this client can read, so it needs this.
    witness_trusted_key: Optional[str] = None
    # Admission gate: the store of pre-approved (artifact, policy, posture,
    # backend) certifications. ``None`` means admission was not asked for. A
    # tuple — EMPTY included — means it was, and a run whose tuple matches none
    # is REFUSED before it starts (fail-closed). An empty store used to read as
    # "no gate", so an operator who pointed --approved-certs at an empty file
    # turned admission off instead of admitting nothing. posture_profile names
    # this run's profile in the tuple (defaults to the preset).
    approved_certs: Optional[tuple] = None
    posture_profile: str = ""
    # JAQ adaptive containment (opt-in, needs a permit). When on, the run observes
    # its own egress telemetry and, on drift, applies a signed time-bound overlay
    # that reduces rights — PimaTika seals OVERLAY_APPLIED/EXPIRED into this run's
    # chain and the attestation lifts them (containment.enforced).
    #
    # Two hooks stay privileged and are injected by the backend (stubbed here so
    # the control flow is testable without root): `jaq_telemetry(controller)`
    # feeds live allowed-egress telemetry (eBPF counters), and `jaq_reconfigure(
    # overlay_or_None)` atomically re-attaches the eBPF allow-list to permit∩Overlay.
    jaq: bool = False
    jaq_baseline: Optional[object] = None            # nazelo_trust.jaq.DriftBaseline
    jaq_telemetry: Optional[object] = None           # Callable[[JaqController], None]
    jaq_reconfigure: Optional[object] = None         # Callable[[Optional[dict]], None]
    # L7 in-sandbox: interpose the stream proxy under a bypass lock, enforcing the
    # permit's per-host L7 contract. Needs root.
    l7: bool = False
    # How the proxy treats a TLS contract. `terminate`: it decrypts with a CA made
    # for this run, which the sandbox trusts, and decides each request on its
    # method and body. `sni`: the host only, the request sealed unseen — for a
    # client that pins its server's key or keeps its own trust store.
    l7_tls: str = "terminate"
    # Appended to preserve positional arguments in the public TrustRun API.
    seal_litatoli: bool = True  # False explicitly skips Litatoli for this run.

    def run(self, command, *, run_id: Optional[str] = None) -> TrustResult:
        """Run *command* with naZelo isolation, optional PimaTika, and optional seal.

        A non-zero command exit is a normal result, not an error. Only a setup
        failure (bad preset, egress requested but unenforceable) raises.
        """
        seals = self.seal_litatoli
        if seals and self.evidence_log is None:
            # Resolved on a copy, so a runner reused for another workspace
            # gets that workspace's chain rather than the first one's.
            return dataclasses.replace(
                self, evidence_log=default_evidence_log(self.workspace)
            ).run(command, run_id=run_id)
        if not seals:
            forbidden = (
                self.evidence_log is not None or self.litatoli_binary is not None
                or self.intoto_out is not None
                or self.sign_intoto or self.attest or self.witness is not None
                or self.eat_out is not None or self.otlp_out is not None
                or self.otlp_url is not None
            )
            if forbidden:
                raise TrustError(
                    "an unsealed run cannot write a Litatoli log, in-toto/EAT/OTLP "
                    "statement, or witness receipt. Remove those options or enable "
                    "Litatoli sealing. Nothing ran.")
        evidence_log = self.evidence_log or default_evidence_log(self.workspace)
        run_preset = presets.get(self.preset)
        if run_preset is None:
            raise TrustError(presets.unknown_preset_message(self.preset))
        # Checked before anything is written to the chain — PimaTika seals its
        # decisions into it next. The workspace is refused whatever the preset
        # grants: which paths are writable is only known once the permit's
        # filesystem section has been applied, and by then PimaTika has
        # written. The profile's write grants are checked once it is built.
        if seals:
            _refuse_chain_under(evidence_log, [self.workspace],
                                "is the workspace the sandbox mounts")
        if self.intoto_out is not None and not (self.artifact_digest or self.code):
            # Said before the run, not discovered after it: an --intoto with
            # nothing to bind to used to run the command and write nothing.
            raise TrustError(
                "--intoto requires --code (or --artifact-digest): a runtime-enforcement "
                "attestation must bind to the artifact it is about. Nothing ran.")
        if run_id is not None:
            _validate_run_id(run_id)
            if seals:
                _check_run_id(run_id, evidence_log)
        _clear_outputs(self)
        run_id = run_id or uuid.uuid4().hex
        # Where this run's entries begin in a chain other runs may share.
        chain_start = _chain_line_count(evidence_log) if seals else 0

        # ── Policy (PimaTika) — DECIDES first, from a signed permit. Its allow/deny
        #    decisions (sealed, with reasons + run_id + permit_digest) define what
        #    naZelo will then enforce. Without a permit, there is no policy engine and
        #    the allow-list is naZelo's raw eBPF rules. ──
        # Sealing is on by default. An explicit no-seal run still verifies its
        # permit and applies PimaTika decisions, but does not persist Litatoli
        # evidence and therefore makes no cryptographic assurance claim.

        if self.code is not None and not self.permit:
            raise TrustError(
                "--code is compared with the digests a permit signed: pass --permit too."
            )
        if self.permit and self.code is None:
            raise TrustError(
                "--permit needs --code: the permit names the digest of the code it is "
                "about, and the run compares it with the code about to run. "
                "Pass the file or directory that runs."
            )
        if (self.config is not None or self.dependencies is not None) and self.code is None:
            raise TrustError(
                "--config and --dependencies are checked beside the code: pass --code too."
            )

        policy_engine = "none"
        # Decisions the signed service graph overturned after PimaTika allowed
        # them: sealed once the run's recorder exists, as their own entries.
        effective_pending: list = []
        permit_digest: Optional[str] = None
        decisions: list[dict] = []
        pimatika_enforcer = None
        # The permit is read ONCE. PimaTika verifies these bytes, and governance
        # and L7 are derived from the same bytes: re-opening the path would
        # let a file replaced after verification decide what is enforced.
        permit_yaml: Optional[str] = None
        if self.permit:
            permit_yaml = Path(self.permit).read_text(encoding="utf-8")
            if self.allow:
                raise TrustError(
                    "pass either --permit (PimaTika decides) or --allow (raw eBPF "
                    "rules), not both — the permit is the policy."
                )
            policy_engine = "pimatika"
            # Policy decides but does not seal; only Trust audits to Litatoli.
            # The projection returns naZelo rules that carry the contract's PORT
            # and transport, not bare hostnames — so the kernel allow-list is a
            # subset of the signed intent, never wider.
            permit_digest, decisions, projected_rules, pimatika_enforcer = _run_pimatika(
                self.permit, run_id, evidence_log, self.signing_key_hex,
                self.probes, audit=seals, permit_yaml=permit_yaml,
                record=lambda event, details: effective_pending.append((event, details)),
            )
            extra_rules = list(projected_rules)
        else:
            extra_rules = _parse_allow_rules(self.allow)

        # ── permit V2 governance (declare-model): project the signed filesystem /
        #    process / secrets capabilities into the sandbox's caps, so a real
        #    backend scopes the workload to exactly what the permit declared. The
        #    projection is subset-safe; the sandbox enforces it (privileged).
        #    Emitting the per-domain `*.enforced` assertions waits on confirming
        #    naZelo enforces each domain — a false Enforced claim is the class of
        #    hole the attestation must never carry. ──
        gov_caps: set = set()
        gov_rules: dict = {}      # domain -> its declared rules, for the assertions
        if self.permit:
            import yaml as _yaml

            from . import permit_governance as _gov
            try:
                _permit_doc = _yaml.safe_load(permit_yaml)
            except _yaml.YAMLError:
                _permit_doc = None
            if _permit_doc:
                gov_caps = set(_gov.governance_caps(_permit_doc))
                _rule_fn = {"filesystem": _gov.filesystem_rules,
                            "process": _gov.process_rules,
                            "secrets": _gov.secrets_rules,
                            "service_graph": _gov.service_graph_rules,
                            "actions": _gov.action_rules}
                for _dom in _gov.governed_domains(_permit_doc):
                    gov_rules[_dom] = _rule_fn[_dom](_permit_doc)

        # ── Profile (naZelo isolation) + egress allow-list (the projection) ──
        # Base caps come from the preset; egress is added only when something is
        # allowed, so a deny-all run needs no privilege and no network.
        try:
            template = run_preset.build_profile(presets.PresetRequest(
                added_capabilities=frozenset(
                    ({"egress"} if extra_rules else set()) | gov_caps),
                network_rules=tuple(extra_rules),
                ttl_seconds=self.timeout + 60,
                owner="nazelo-trust",
            ))
        except Exception as exc:  # noqa: BLE001 — a preset refuses in its own words
            raise TrustError(
                f"preset {self.preset!r} cannot run here: {exc}") from exc
        # A permit filesystem section REPLACES the preset's filesystem: the
        # workload reads and writes what the permit declared, plus the files it
        # was verified as (it cannot run without reading its own code). The
        # workspace is reachable only if the permit names it or a path above it;
        # otherwise the command starts in /tmp, the one directory every
        # backend provides.
        run_cwd = None
        if "filesystem" in gov_rules:
            fs_caps = {c for c in gov_caps if c.startswith("fs:")}
            for path in (self.code, self.config, self.dependencies):
                if path is not None:
                    fs_caps.add(f"fs:read:{Path(path).resolve()}")
            template = presets.scope_filesystem(template, fs_caps)
            ws = Path(self.workspace).resolve()
            declared = [Path(c.split(":", 2)[2]).resolve() for c in fs_caps]
            if not any(ws == d or d in ws.parents for d in declared):
                run_cwd = Path("/tmp")
        profile = new_execution_profile(template)
        if seals:
            _refuse_chain_under(evidence_log,
                                _workload_writable(profile, self.workspace),
                                "the workload is granted write access to")
        _ensure_signing_key()
        token = issue_token(profile)

        # ── Evidence (Litatoli) — the same recorder seals BOTH the sandbox
        #    lifecycle and the PimaTika egress decisions, so one chain holds the
        #    whole run. The backend stamps run_id into every event it emits. ──
        if seals:
            recorder = LitatoliEvidenceRecorder(
                log_file=evidence_log,
                profile={
                    "trust_level": int(profile.trust_level),
                    "capabilities": sorted(profile.capabilities),
                    # A preset may add rules of its own — a domain preset grants
                    # its simulated peer. Sealing only the capabilities would
                    # hide which addresses the run could reach and who granted
                    # them, so the labels go in the chain.
                    "network_rules": [
                        getattr(r, "label", None) or str(r)
                        for r in profile.network_rules
                    ],
                    "preset": self.preset,
                    "run_id": run_id,
                },
                binary=_resolve_litatoli_binary(self.litatoli_binary),
                fail_closed=self.fail_closed,
            )
            recorder = _PersistenceLedger(recorder)
        else:
            from nazelo.protocols import NullEvidenceRecorder
            recorder = NullEvidenceRecorder()

        # The effective policy, beside PimaTika's verdict: an ALLOW the service
        # graph narrowed away is sealed as a refusal of its own, in this run, so
        # the chain never reads as if the target was reachable.
        # Each one must be in the chain before anything runs: a refusal that
        # was not sealed leaves PimaTika's ALLOW standing alone, and a chain
        # that says the target was reachable — whatever is sealed after it.
        if seals:
            for _event, _details in effective_pending:
                _sealed = recorder.record_sandbox_event(
                    _event, {**_details, "run_id": run_id, "permit_digest": permit_digest})
                if not entry_persisted(_sealed):
                    raise TrustError(
                        f"the effective refusal of {_details.get('target')!r} could not be "
                        "sealed, so the chain would show only PimaTika's ALLOW for it: "
                        f"{getattr(_sealed, 'error_message', None) or 'no reason given'}. "
                        "Nothing ran.")

        # ── Network enforcement (naZelo's eBPF egress controller) — only when the
        #    profile grants egress. This enforces the allow-list at the kernel;
        #    it is the ENFORCEMENT layer, not the decision. With a permit, the
        #    allow-list is PimaTika's projected decisions (PimaTika decides here,
        #    naZelo enforces); without one it is the raw --allow rules. Refuse
        #    rather than run unenforced. ──
        egress_controller = None
        egress_governed = False
        # Network rules without the egress capability is what a domain preset
        # produces: the profile grants its simulated peer, and reaching a peer
        # is reaching the network. The filter attaches whenever the sandbox can
        # reach anything at all, which is the rule the capability was standing
        # in for.
        if "egress" in profile.capabilities or profile.network_rules:
            from nazelo.ebpf_egress import EbpfEgressController

            reason = EbpfEgressController.unavailable_reason()
            if reason is not None:
                code, detail = reason
                raise TrustError(
                    f"egress was allowed but it cannot be enforced here [{code}]: "
                    f"{detail} Or drop the allow-rules to run with no network. "
                    "naZelo Trust will not run an egress-granting workload it "
                    "cannot enforce."
                )
            egress_controller = EbpfEgressController(recorder)
            egress_governed = True

        # L7 in-sandbox: build the per-host policy from the permit's usage_contracts,
        # restricted to the hosts PimaTika allowed (so the proxy admits only the
        # governed set). Only when --l7 is on and egress is actually governed.
        #
        # **Refuse rather than run unenforced**, the same rule as egress above.
        # This used to fall through to `l7_policy = None` and start the sandbox
        # with no proxy: an operator who asked for the L7 contract to be policed
        # got a run that looked normal, an attestation carrying no `l7.enforced`
        # claim, and nothing anywhere saying why. The attestation was honest —
        # it is built from sealed decisions, and there were none — but silence
        # is not an answer to "enforce this".
        l7_policy = None
        if self.l7:
            reason = None
            if not self.permit:
                reason = ("no_permit", "--l7 reads the contract from a permit, and none was given.")
            elif not egress_governed:
                reason = ("no_governed_egress",
                          "this profile grants no egress, so there is no traffic "
                          "to interpose.")
            else:
                # What the policy engine ALLOWED, not what the permit declared.
                # Under --l7 the kernel allow-list becomes the proxy address
                # alone, so this map is the only thing left deciding which
                # hosts are reachable.
                l7_policy, reason = _l7_policy_from_permit(
                    Path(self.permit),
                    {d["target"] for d in decisions if d.get("allowed")},
                    permit_yaml=permit_yaml,
                    tls=self.l7_tls,
                )
            if reason is not None:
                code, detail = reason
                raise TrustError(
                    f"--l7 was asked for and there is no L7 contract to enforce "
                    f"[{code}]: {detail} Drop --l7 to run with the kernel filter "
                    "alone. naZelo Trust will not silently run without the "
                    "interposition it was asked for."
                )

        # JAQ LIVE driver: when JAQ is on and egress is governed, drive adaptive
        # containment DURING the run (the backend ticks it), so a drift tightens
        # the live eBPF filter atomically mid-run — not post-hoc against a dead
        # sandbox. Without governed egress there is no filter to reconfigure, so
        # the post-hoc control-flow path below is used instead.
        jaq_tick = None
        jaq_holder = None
        if self.jaq and egress_governed and pimatika_enforcer is not None:
            jaq_tick, jaq_holder = _make_jaq_live(
                self, pimatika_enforcer, decisions, extra_rules, run_id)

        try:
            backend = run_preset.build_backend(
                workspace_path=Path(self.workspace),
                token=token,
                profile=profile,
                egress_controller=egress_controller,
                evidence_recorder=recorder,
                run_id=run_id,
                **({"l7_policy": l7_policy} if l7_policy else {}),
                **({"jaq_tick": jaq_tick} if jaq_tick else {}),
            )
        except Exception as exc:  # noqa: BLE001 — surface setup failure plainly
            raise TrustError(
                f"failed to build the sandbox for preset {self.preset!r}: {exc}"
            ) from exc
        # Only this run's entries back this run's assertions: the backend may
        # stamp its own run_id, so both are this run's.
        scope = _RunScope(
            run_ids=frozenset({run_id, getattr(backend, "_run_id", run_id)}),
            after_line=chain_start)

        if not backend.is_available():
            # Say why, as the backend measured it. "Its runtime tool is missing
            # from PATH" was printed when bwrap was installed and refused by
            # the host (user namespaces restricted), sending people to install
            # what was there.
            raise TrustError(
                f"the {type(backend).__name__} isolation backend, which preset "
                f"{self.preset!r} runs on, is not available on this host: "
                f"{_backend_unavailable_reason(backend)}. `nazelo-trust doctor` "
                "checks the same thing.")

        # ── Workload binding — BEFORE anything runs. The permit signed the digests
        #    of a code, a config and its dependencies; recompute them on what is
        #    about to run and refuse anything else. The comparison is sealed
        #    either way, so the chain says which workload the decisions are
        #    about. The code digest then IS the artifact digest: a value the
        #    caller asserts is only accepted when it says the same thing. ──
        artifact_digest = self.artifact_digest
        workload_status = "not-checked"
        if self.code is not None:
            report = _verify_workload(
                pimatika_enforcer, self.code, self.config, self.dependencies)
            recorder.record_sandbox_event(
                "nazelo.workload.verified" if report["ok"] else "nazelo.workload.refused",
                {
                    "run_id": run_id,
                    "permit_digest": permit_digest,
                    "checks": [
                        {k: c.get(k) for k in
                         ("field", "path", "declared", "observed", "ok", "reason")}
                        for c in report["checks"]
                    ],
                },
            )
            if not report["ok"]:
                raise TrustError(
                    "the workload is not the one the permit signed, so it was not "
                    "launched: " + "; ".join(report["errors"])
                    + f" [{', '.join(report['reasons'])}]"
                )
            code_digest = report["checks"][0]["observed"]
            if artifact_digest and artifact_digest != code_digest:
                raise TrustError(
                    f"--artifact-digest {artifact_digest} is not the digest of "
                    f"--code ({code_digest}); drop it, the code digest is used."
                )
            artifact_digest = code_digest
            workload_status = "verified"

        # ── Admission gate — BEFORE anything runs. Refuse a run whose
        #    (artifact, policy/permit, posture profile, backend) is not a
        #    pre-approved certification. This is the build/test -> approval ->
        #    execution lock PimaTika cannot see (it only knows the permit it is
        #    handed). Fail-closed: no match, no run. ──
        admission_status = "not-required"
        admission_assn = None
        if self.approved_certs is not None:
            if not artifact_digest:
                raise TrustError(
                    "admission requires --artifact-digest: a run about no "
                    "identified artifact cannot be matched to an approval."
                )
            candidate = CertificationSubject(
                artifact_digest=artifact_digest,
                policy_digest=permit_digest or "none",
                posture_profile=self.posture_profile or self.preset,
                backend=getattr(backend, "backend_name", type(backend).__name__),
            )
            admitted = admits(candidate, self.approved_certs)
            admission_assn = admission_assertion(
                run_id=run_id, candidate=candidate, admitted=admitted)
            recorder.record_sandbox_event("nazelo.admission.decision", {
                "run_id": run_id,
                "artifact_digest": candidate.artifact_digest,
                "policy_digest": candidate.policy_digest,
                "posture_profile": candidate.posture_profile,
                "backend": candidate.backend,
                "admitted": admitted,
                "assurance_class": admission_assn.assurance_class.value,
            })
            admission_status = "admitted" if admitted else "refused"
            if not admitted:
                raise TrustError(
                    "admission REFUSED: this run's (artifact, policy, posture, "
                    "backend) matches no approved certification. Nothing ran."
                )

        # ── The pre-exec anchor. Everything sealed so far — PimaTika's decisions,
        #    the workload check, the admission decision, this marker — happened
        #    before the command could touch anything. Its position and signature
        #    are kept here, outside the chain, so the end of the run can tell a
        #    chain that still holds them from one that was cut or restarted
        #    while the command ran. ──
        recorder.record_sandbox_event("nazelo.run.started", {
            "run_id": run_id, "preset": self.preset, "chain_start": chain_start})
        anchor = _run_anchor(evidence_log, chain_start, scope.run_ids) if seals else None

        try:
            result = backend.execute(ExecutionRequest(
                command=command, timeout=self.timeout, cwd=run_cwd))
        except TrustError:
            raise
        except Exception as exc:  # noqa: BLE001 — naZelo's refusal, in its words
            # naZelo fails a run whose evidence it could not seal, rather than
            # hand back a result nothing recorded. That is a refusal of the
            # run, not a workload exit, and it is reported as one: a traceback
            # here read as a crash of this tool.
            raise TrustError(
                f"naZelo stopped the run [{type(exc).__name__}]: {exc}. "
                + (f"Whatever was sealed before it is in {evidence_log}; no statement was written."
                   if seals else "The run was explicitly unsealed; no evidence statement exists.")
            ) from exc
        # naZelo refuses a run whose sandbox.create it could not seal, and
        # answers rather than raises: the refusal is the result's reason, and
        # nothing of the command ran. Reported as a refusal, not an exit code.
        _refusal = getattr(getattr(result, "reason", None), "value",
                           getattr(result, "reason", None))
        if _refusal == "evidence_unsealed":
            raise TrustError(
                "naZelo refused the run [evidence_unsealed]: the sandbox's creation "
                f"could not be sealed ({(getattr(result, 'stderr', '') or '').strip()[:300]}"
                "). Nothing ran; no statement was written.")
        # Any other lifecycle event naZelo could not seal is in the result; the
        # chain then does not hold the run as it happened, so it is not sealed.
        _lifecycle_lost = sorted({
            str(f.get("event")) for f in (getattr(result, "evidence_failures", ()) or ())
            if isinstance(f, dict) and not f.get("tolerated")})

        # JAQ adaptive containment. When egress is governed the LIVE driver
        # (jaq_tick, above) already ran the loop DURING the workload and tightened
        # the filter atomically mid-run — so here we only run the post-hoc
        # control-flow path for the ungoverned case (no live filter to reconfigure),
        # which still seals overlay transitions for the attestation.
        _jaq_ticked = jaq_holder is not None and jaq_holder.get("ctl") is not None
        if self.jaq and pimatika_enforcer is not None and not _jaq_ticked:
            _drive_jaq(self, pimatika_enforcer, decisions, scope, run_id)

        # Seal the command's own output into the chain. This is the WORKLOAD's
        # report of what it observed (e.g. which egress it saw OPEN or BLOCKED) —
        # NOT an independent enforcer observation of each packet; a compromised
        # workload can misreport. It is sealed so an auditor reads it beside the
        # PimaTika decisions and the naZelo lifecycle, under one run_id. The
        # enforcer's own per-drop evidence (naZelo eBPF) is separate, future work.
        wl = validate(Assertion(
            assertion_type="workload.output",
            version=1,
            subject=Subject(run_id=run_id),
            source_identity=SourceIdentity(component="workload"),
            observation_mode=ObservationMode.IMPORTED,
            completeness_scope="none",
            enforcement_status=EnforcementStatus.NOT_APPLICABLE,
        ))
        recorder.record_sandbox_event("nazelo.workload.output", {
            "run_id": run_id,
            "exit_code": result.exit_code,
            "stdout": result.stdout,
            "stderr": result.stderr,
            # Contract fields (machine-readable, not a prose disclaimer): the
            # workload's self-report is IMPORTED — it proves NO absence and is
            # never read as enforcer evidence (docs/EVIDENCE-CONTRACT.md §1).
            "assurance_class": wl.assurance_class.value,
            "observation_mode": wl.observation_mode.value,
            "completeness_scope": wl.completeness_scope,
            "source_identity": wl.source_identity.component,
            "note": "workload self-report, not enforcer-observed",
        })

        # permit V2 decide-model — probe the agent-action gate built from this permit
        # and seal each outcome BEFORE the chain head is closed. A probe, not
        # enforcement: the workload's own actions do not pass through this gate,
        # so its refusals back `actions.gate.checked` (Observed), never an
        # Enforced claim about what the workload did.
        decide_denials: dict = {}
        if seals and "actions" in gov_rules:
            decide_denials["actions"] = _drive_action_gate(
                recorder, run_id, gov_rules["actions"])
        # Service graph — the egress targets the graph narrowed away (a
        # contract-permitted target that is not an out-edge of this service) are
        # already sealed as PimaTika DENY decisions; count them so
        # service_graph.enforced rests on the real refusal, not just the topology.
        if "service_graph" in gov_rules:
            decide_denials["service_graph"] = [
                {"target": d["target"], "reason": "service_graph_narrowed"}
                for d in (decisions if self.permit else [])
                if not d["allowed"] and "service_graph" in (d.get("reason") or "")
            ]

        effective_run_id = getattr(backend, "_run_id", run_id)

        # ── Attested path, the proof: the adversarial suite runs BEFORE the head
        #    is captured, so its records are inside the chain the statement
        #    commits to. Each probe runs in a sandbox of its own, under its own
        #    run — correlated to this one, never read as this run's lifecycle —
        #    and its result is sealed in THIS run, naming that run. ──
        posture_attested = False
        adv_outcome = None
        adv_assertions: list = []
        if self.attest:
            probe_recorders: dict = {}

            def _probe_backend(probe_run: str):
                # A token of its own, sized for the probe — the run's was
                # sized for the run's command and may have little left — and a
                # filter whose events are the probe's, not the run's: drops a
                # probe provoked must never count as the run's.
                probe_token, probe_profile = _probe_grant(template)
                probe_recorder = _ScopedRecorder(recorder, probe_run)
                probe_recorders[probe_run] = probe_recorder
                return run_preset.build_backend(
                    workspace_path=Path(self.workspace),
                    token=probe_token,
                    profile=probe_profile,
                    egress_controller=(EbpfEgressController(probe_recorder)
                                       if egress_controller is not None else None),
                    evidence_recorder=probe_recorder,
                    run_id=probe_run,
                    **({"l7_policy": l7_policy} if l7_policy else {}),
                )

            adv_outcome, adv_assertions = run_adversarial(
                backend_for=_probe_backend, run_id=effective_run_id,
                timeout=PROBE_TIMEOUT_S,
                artifact_digest=artifact_digest,
                backend_name=result.backend_name,
                record=(recorder.record_sandbox_event if seals else None),
                drops_for=lambda probe_run: (
                    probe_recorders[probe_run].drops
                    if probe_run in probe_recorders else ()),
            )
            # Attested-grade: EVERY DECISIVE escape probe blocked AND the boundary
            # is not a privileged host setup (MicroVM). On a MicroVM, decisive
            # means the egress and vsock crossings — a raw socket created in the
            # guest kernel is not a breach. On any other backend, or on a single
            # decisive breach/inconclusive, the ceiling stays `enforced`.
            posture_attested = (
                adv_outcome.passed
                and result.backend_name in ATTESTED_GRADE_BACKENDS
            )

        # The head is read last, once every record of the run — the probes'
        # included — is in the chain.
        sealed = _sealed_ok(recorder, run_id, evidence_log) if seals else False
        # A marker that reached the file is not yet a chain that holds the
        # run: litatoli verifies the whole chain against this run's own signer,
        # and the run's first record and pre-exec anchor must still be where
        # they were. Only then is the run sealed, and only entries litatoli
        # verified are read back into the statement — a line the workload
        # appended without a signature is in the file and in no assertion.
        seal = (_verify_run_chain(
            evidence_log, anchor, scope.run_ids, self.litatoli_binary)
            if sealed else _ChainCheck(problem="the run's closing record was not sealed"))
        if not seals:
            seal = _ChainCheck(problem="Litatoli sealing was disabled by the caller")
        if seal.ok and _lifecycle_lost:
            seal = _ChainCheck(problem=(
                "naZelo could not seal these lifecycle events: "
                + ", ".join(_lifecycle_lost)))
        sealed = seal.ok
        chain_head = seal.head
        scope = dataclasses.replace(scope, verified_seqs=seal.verified_seqs,
                                    first_seq=seal.first_seq)

        # Transversal rule: if the enforcer governed egress but its own drop
        # evidence could not be read, the observation is incomplete and the run
        # must not reach Attested.
        egress_evidence_available = (
            _egress_evidence_available(evidence_log, scope) if seals else True)

        # ── Attested path: DECLARE the posture, PROVE it (adversarial suite),
        #    ANCHOR the head (external witness). Each gate is fail-closed; the
        #    ceiling reaches `attested` only when all hold. ──
        _posture = capture_posture(
            backend_name=result.backend_name,
            egress_governed=egress_governed,
            setup_capabilities=(("CAP_SYS_ADMIN",)
                                if egress_governed
                                and result.backend_name not in ATTESTED_GRADE_BACKENDS
                                else ()),
            # The ACTUAL VMM config the backend ran, if it surfaces one — sealed
            # by its digest, not the intended config. Absent → no config claim.
            runtime_config=getattr(result, "runtime_config", None),
        )
        extra_assertions = [posture_assertion(
            run_id=effective_run_id,
            artifact_digest=artifact_digest,
            posture=_posture,
        )]
        _rt_config_assn = posture_runtime_config_assertion(
            run_id=effective_run_id,
            artifact_digest=artifact_digest,
            posture=_posture,
        )
        if _rt_config_assn is not None:
            extra_assertions.append(_rt_config_assn)
        if admission_assn is not None:
            extra_assertions.insert(0, admission_assn)
        # Lift the enforcer's sealed OT protocol blocks into the attestation.
        _pblocks = _protocol_blocks_from_chain(evidence_log, scope) if seals else []
        if _pblocks:
            extra_assertions.append(_protocol_enforced_assertion(
                run_id=effective_run_id, artifact_digest=artifact_digest,
                blocks=_pblocks))
        # Lift the L7 stream proxy's sealed decisions into the attestation.
        _l7 = _l7_decisions_from_chain(evidence_log, scope) if seals else []
        if _l7:
            extra_assertions.append(_l7_enforced_assertion(
                run_id=effective_run_id, artifact_digest=artifact_digest,
                decisions=_l7))
        # Lift JAQ adaptive-containment transitions into the attestation.
        _transitions = _overlay_transitions_from_chain(evidence_log, scope) if seals else []
        if _transitions:
            extra_assertions.append(_containment_enforced_assertion(
                run_id=effective_run_id, artifact_digest=artifact_digest,
                transitions=_transitions))
        # Lift permit V2 governance into the attestation, one Enforced assertion per
        # governed domain — the same pattern as egress.enforced (emitted because
        # the enforcer was configured to hold the workload to the declared set;
        # any sealed denial is folded into the scope).
        for _dom, _rules in gov_rules.items():
            if _dom == "actions":
                extra_assertions.append(_action_gate_checked_assertion(
                    run_id=effective_run_id, artifact_digest=artifact_digest,
                    scope=_governance_scope(_dom, _rules),
                    refusals=decide_denials.get("actions", [])))
                continue
            # nazelo enforces the sandbox-scoped domains AND the action gate that
            # refused the class; pimatika decides the per-edge egress of the graph.
            _src = "nazelo" if _dom in ("filesystem", "process", "secrets",
                                        "actions") else "pimatika"
            _event = _GOVERNANCE_DENIAL_EVENT.get(_dom)
            if _dom in decide_denials:
                # decide-model refusals are counted from the in-process driver
                # that produced (and sealed) them, not a chain re-scan.
                _denials = decide_denials[_dom]
            else:
                _denials = (_governance_denials_from_chain(self.evidence_log, _event, scope)
                            if (seals and _event) else [])
            extra_assertions.append(_governance_enforced_assertion(
                assertion_type=f"{_dom}.enforced", source=_src,
                run_id=effective_run_id, artifact_digest=artifact_digest,
                scope=_governance_scope(_dom, _rules), denials=_denials))
        extra_assertions.extend(adv_assertions)

        # The certified conditions carried in the statement (informative, and the
        # fallback binding for a run that emits no portable statement).
        run_conditions = {
            "artifact_digest": artifact_digest,
            "policy_digest": permit_digest,
            "posture_profile": self.posture_profile or None,
            "backend": result.backend_name,
        }

        # The witness's identity is known before it cosigns — build the outcome
        # (receipt still None) so the portable statement can be assembled, then
        # the witness commits to a digest of that WHOLE statement.
        will_witness = self.witness is not None and sealed and chain_head
        outcome = TrustResult(
            run_id=effective_run_id,
            exit_code=result.exit_code,
            stdout=result.stdout,
            stderr=result.stderr,
            backend=result.backend_name,
            verified=bool(seals and getattr(result, "verified", False)),
            sealed=sealed,
            egress_governed=egress_governed,
            evidence_log=evidence_log if seals else None,
            seal_requested=seals,
            truncated=bool(getattr(result, "truncated", False)),
            reason=getattr(getattr(result, "reason", None), "value",
                           getattr(result, "reason", None)),
            verification_status=getattr(getattr(result, "verification_status", None),
                                        "value", getattr(result, "verification_status", None)),
            runtime_config=getattr(result, "runtime_config", None),
            policy_engine=policy_engine,
            permit_digest=permit_digest,
            decisions=tuple(decisions),
            chain_head=chain_head,
            posture_attested=posture_attested,
            witness_id=(self.witness.witness_id if will_witness else None),
            witness_independent=bool(
                will_witness and getattr(self.witness, "independent", False)),
            witness_receipt=None,
            adversarial=(adv_outcome.as_predicate() if adv_outcome is not None else None),
            admission_status=admission_status,
            workload_status=workload_status,
            egress_evidence_available=egress_evidence_available,
            evidence_lost=tuple(getattr(recorder, "lost", ())),
            chain_span=seal.span,
            seal_problem=seal.problem if seals else None,
        )

        # Build the statement first (receipt still None) — the witness will commit
        # to its digest so EVERY field is bound, not an enumerated subset.
        #
        # **No statement for a run that is not sealed.** One was written and
        # DSSE-signed with sealed=False nowhere in it, and `verify --dsse
        # --producer-key` said OK: a signed attestation about a run whose
        # evidence does not exist. The run's outputs were cleared when it
        # began, so the path holds nothing rather than a previous run's proof.
        statement = None
        if self.intoto_out is not None and artifact_digest and sealed:
            statement = _build_statement(
                self, outcome, artifact_digest=artifact_digest,
                egress_governed=egress_governed,
                permit_digest=permit_digest, extra_assertions=extra_assertions,
                egress_evidence_available=egress_evidence_available,
                run_conditions=run_conditions)

        if will_witness:
            if statement is not None:
                commit_head = statement_binding(statement)   # bind the WHOLE statement
            elif artifact_digest:
                commit_head = binding_head(chain_head, run_conditions)
            else:
                commit_head = chain_head
            # The receipt is checked BEFORE the run claims it. The claim used
            # to rest on the witness class saying it was independent: a fake
            # Rekor answering logID "evil" and a bogus signed timestamp was
            # reported as an external anchor, and an unreachable one escaped
            # as a traceback after the chain was sealed.
            try:
                receipt = self.witness.cosign(HeadRecord(
                    log_id=str(self.evidence_log), sequence=0,
                    head=commit_head, run_id=effective_run_id,
                )).as_dict()
            except Exception as exc:  # noqa: BLE001 — any failure is the anchor's
                problem = (f"the witness {self.witness.witness_id} could not anchor the "
                           f"run ({type(exc).__name__}: {exc})")
            else:
                problem = _receipt_problem(self.witness, receipt, commit_head,
                                           self.witness_trusted_key)
            if problem:
                outcome.witness_id = None
                outcome.witness_independent = False
                raise WitnessError(
                    f"{problem}. The run is sealed (chain head {chain_head} in "
                    f"{self.evidence_log}); no statement was written.", result=outcome)
            outcome.witness_receipt = receipt

        if statement is not None:
            # Insert the receipt into the statement the witness committed to.
            statement["predicate"]["witness_receipt"] = outcome.witness_receipt
            _write_statement(self, statement)
            outcome.attestation = self.intoto_out

        return outcome


#: How long one adversarial probe may take: its command's own timeout plus
#: the setup a sandbox needs (namespace, filter, launch gate).
PROBE_TIMEOUT_S = 20
PROBE_SETUP_S = 60


def _probe_grant(template):
    """A capability token for ONE adversarial probe: the run's capabilities
    and rules — the boundary under test — owned as a probe, and alive long
    enough for the probe's command and setup. Never the run's own token."""
    probe_template = dataclasses.replace(
        template, owner=f"{template.owner}.probe",
        ttl_seconds=PROBE_TIMEOUT_S + PROBE_SETUP_S)
    probe_profile = new_execution_profile(probe_template)
    return issue_token(probe_profile), probe_profile


class _PersistenceLedger:
    """The run's recorder, noting every entry that did not reach the chain.

    A recorder told not to fail closed answers ``verified`` for an entry it
    lost, so the run goes on; ``attested`` rests on the chain holding every
    record of the run, and is refused while :attr:`lost` names any."""

    def __init__(self, inner) -> None:
        self.inner = inner
        self.lost: list[str] = []

    def record_sandbox_event(self, event, details):
        result = self.inner.record_sandbox_event(event, details)
        if not entry_persisted(result):
            self.lost.append(event)
        return result


class _ScopedRecorder:
    """A recorder that writes every event under *run_id*, unless the event
    names its own. What a probe's sandbox and filter record is the probe's."""

    def __init__(self, inner, run_id: str) -> None:
        self._inner = inner
        self._run_id = run_id
        #: The drops the enforcer sealed through this recorder: what shows a
        #: silent drop was a block, for a probe that saw only a timeout.
        self.drops: list = []

    def record_sandbox_event(self, event, details):
        if event == "sandbox.network.blocked":
            self.drops.extend(details.get("drops") or ())
        return self._inner.record_sandbox_event(
            event, details if "run_id" in details else {**details, "run_id": self._run_id})


def _build_run_assertions(*, run_id, artifact_digest, egress_governed, permit_digest,
                          egress_evidence_available=True, l7_interposed=False):
    """The canonical assertions a run substantiates, each validated so its class
    is derived, never claimed. Kept honest: the workload's output is Imported;
    a signed permit's decisions are Observed; egress the enforcer applied is
    Enforced. Posture attestation and an external witness (which would unlock
    Attested) are not produced here yet."""
    subj = lambda: Subject(run_id=run_id, artifact_digest=artifact_digest)  # noqa: E731
    out = [
        validate(Assertion(
            assertion_type="workload.output", version=1, subject=subj(),
            source_identity=SourceIdentity(component="workload"),
            observation_mode=ObservationMode.IMPORTED,
            completeness_scope="none",
            enforcement_status=EnforcementStatus.NOT_APPLICABLE,
        )),
    ]
    if permit_digest:
        out.append(validate(Assertion(
            assertion_type="policy.decision", version=1, subject=subj(),
            source_identity=SourceIdentity(component="pimatika"),
            observation_mode=ObservationMode.OBSERVED,
            completeness_scope=f"the egress decisions under permit {permit_digest}",
            enforcement_status=EnforcementStatus.NOT_APPLICABLE,
            policy_digest=permit_digest,
        )))
    if egress_governed:
        out.append(validate(Assertion(
            assertion_type="egress.enforced", version=1, subject=subj(),
            source_identity=SourceIdentity(component="nazelo"),
            observation_mode=ObservationMode.ENFORCED,
            completeness_scope=_egress_scope(l7_interposed),
            enforcement_status=EnforcementStatus.ENFORCED,
            policy_digest=permit_digest,
            # The enforcer acted; whether its own drop evidence was readable is
            # sealed here so a verifier sees an incomplete observation, never a
            # silent Attested claim over evidence that never arrived.
            observation_status=(None if egress_evidence_available
                                else OBSERVATION_UNAVAILABLE),
        )))
    return out


@dataclass(frozen=True)
class _RunScope:
    """Which entries of a chain belong to ONE run.

    The default chain (``.nazelo-trust/evidence/chain.jsonl``) is shared by
    every run in a directory, so a scan that read it whole lifted another run's
    blocks, decisions and denials into this run's attestation. An entry is this
    run's when its signed ``payload.run_id`` is one of ``run_ids``, and it was
    written after line ``after_line`` — the chain's length when the run began.

    An entry with no ``run_id`` belongs to no run. Admitting one on position
    alone would let a run overlapping another claim its transitions, so
    PimaTika's containment overlays carry the run they contain, and an id-less
    one is left unattributed.
    """

    run_ids: frozenset
    after_line: int = 0
    #: The ``seq`` of every entry litatoli verified, once the run has had its
    #: chain verified; ``None`` before that. When set, an entry is this run's
    #: only if its seq is in here and not before ``first_seq`` — its position
    #: in the file is not used, since a chain restarted mid-run moves it.
    verified_seqs: Optional[frozenset] = None
    first_seq: Optional[int] = None


def _chain_line_count(evidence_log: Path) -> int:
    """How many entries the chain holds now (0 when it does not exist yet)."""
    try:
        with open(evidence_log, "rb") as fh:
            return sum(1 for line in fh if line.strip())
    except OSError:
        return 0


def _run_entries(evidence_log: Path, scope: _RunScope):
    """Yield ``(payload, inner)`` for each entry of the chain that is this
    run's. ``inner`` is a naZelo event's decoded ``payload.stdout`` (``{}`` for
    a PimaTika entry, which carries its fields on the payload itself)."""
    try:
        lines = [line for line in evidence_log.read_text().splitlines() if line.strip()]
    except OSError:
        return
    verified = scope.verified_seqs
    start = 0 if verified is not None else scope.after_line
    for index, line in enumerate(lines[start:], start=start):
        try:
            entry = json.loads(line)
            if verified is not None:
                # Raw JSON is not evidence: a line is read back only when
                # litatoli verified the entry at its seq, AND the line sits
                # where that seq must be (a verified chain runs 1, 2, 3 …). A
                # copy of a verified line appended later carries a verified
                # seq too; its position is what gives it away.
                seq = entry.get("seq")
                if (seq not in verified or seq != index + 1
                        or seq < (scope.first_seq or 0)):
                    continue
            payload = entry.get("payload", {})
            if payload.get("run_id") not in scope.run_ids:
                continue
            stdout = payload.get("stdout")
            inner = json.loads(stdout) if stdout else {}
            if not isinstance(inner, dict):
                inner = {}
        except (json.JSONDecodeError, TypeError, AttributeError):
            continue
        yield payload, inner


def _egress_evidence_available(evidence_log: Path, scope: _RunScope) -> bool:
    """``False`` iff the enforcer governed egress but its own drop evidence could
    not be read — a sealed ``sandbox.network.blocked`` whose
    ``block_evidence_available`` is ``False``.

    The transversal rule: enforcement may
    still hold, but an unreadable observation is not a complete one, so the run
    must be capped below Attested rather than claim a proof it cannot show.
    Absence of the event is not a failure — nothing sealed contradicts the
    observation, and the egress-governed gate handles the rest."""
    for _payload, inner in _run_entries(evidence_log, scope):
        if (inner.get("event") == "sandbox.network.blocked"
                and (inner.get("details") or {}).get("block_evidence_available") is False):
            return False
    return True


def _governance_denials_from_chain(evidence_log: Path, event_name: str,
                                   scope: _RunScope) -> list:
    """Scan the sealed chain for a naZelo governance-denial event (e.g.
    ``sandbox.filesystem.blocked`` / ``sandbox.process.blocked``) and return its
    sealed ``details.denials`` — an access the permit did not permit that the
    sandbox blocked. naZelo events nest the payload in ``payload.stdout``."""
    denials: list = []
    for _payload, inner in _run_entries(evidence_log, scope):
        if inner.get("event") == event_name:
            denials.extend((inner.get("details") or {}).get("denials", []))
    return denials


def _governance_enforced_assertion(*, assertion_type, source, run_id,
                                   artifact_digest, scope, denials=()):
    """A generic Enforced governance assertion — lifts a permit V2 domain
    (filesystem / process / secrets / service-graph / actions) into the portable
    attestation, the same pattern as egress.enforced / l7.enforced."""
    return validate(Assertion(
        assertion_type=assertion_type,
        version=1,
        subject=Subject(run_id=run_id, artifact_digest=artifact_digest),
        source_identity=SourceIdentity(component=source),
        observation_mode=ObservationMode.ENFORCED,
        completeness_scope=f"{scope}; {len(denials)} access(es) denied and sealed",
        enforcement_status=EnforcementStatus.ENFORCED,
    ))


# Which naZelo/PimaTika event seals a denial for each declare-model domain.
_GOVERNANCE_DENIAL_EVENT = {
    "filesystem": "sandbox.filesystem.blocked",
    "process": "sandbox.process.blocked",
    "secrets": "sandbox.secrets.blocked",
}


def _action_gate_checked_assertion(*, run_id, artifact_digest, scope, refusals):
    """What the action-gate probe shows, and no more: the gate this permit builds
    authorises every declared class and refuses the rest.

    Observed, not Enforced. An ``actions.enforced`` counted from the probe's
    own synthetic refusals would say the run's actions were held to the permit —
    but the workload's actions never pass through this gate, so nothing would
    have held them. An ``actions.enforced`` belongs to a
    run whose workload asks the gate for each action, which no backend does yet.
    """
    return validate(Assertion(
        assertion_type="actions.gate.checked",
        version=1,
        subject=Subject(run_id=run_id, artifact_digest=artifact_digest),
        source_identity=SourceIdentity(component="nazelo"),
        observation_mode=ObservationMode.OBSERVED,
        completeness_scope=(
            f"{scope}; the gate built from the permit was probed in-process and "
            f"refused {len(refusals)} synthetic request(s); the workload's own "
            "actions were not routed through it"),
        enforcement_status=EnforcementStatus.NOT_APPLICABLE,
    ))


def _drive_action_gate(recorder, run_id: str, action_rules: dict) -> list:
    """Probe the permit V2 agent-action gate and seal each outcome, so
    ``actions.gate.checked`` rests on a real refusal by the gate this permit
    builds — of synthetic requests, not of anything the workload did.

    The gate is cooperative (a signed per-action token; no token, no action) but
    not bypassable: it refuses, cryptographically, any class the permit did not
    declare and any HITL class invoked without an approval. This drives it once
    per run — every declared class is authorised (positive control), a synthetic
    undeclared class is refused, and each HITL class is refused when unapproved —
    and returns the refusals (sealed as ``nazelo.action.gate.blocked``, each
    marked ``probe: true``) for the assertion to count. Non-privileged: pure
    in-process crypto.
    """
    from cryptography.hazmat.primitives.asymmetric import ed25519

    from nazelo.action_gate import ActionClassGate, ActionDenied as _Denied

    allowed = [c.get("action_class") for c in action_rules.get("allowed", [])
               if c.get("action_class")]
    hitl = [c.get("action_class") for c in action_rules.get("allowed", [])
            if c.get("action_class") and c.get("hitl")]
    gate = ActionClassGate(signing_key=ed25519.Ed25519PrivateKey.generate(),
                           allowed_classes=frozenset(allowed),
                           hitl_classes=frozenset(hitl))
    denials: list = []

    def _seal(event: str, detail: dict) -> None:
        recorder.record_sandbox_event(event, {"run_id": run_id, "probe": True, **detail})

    # Positive control: every declared class authorises (HITL ones with approval).
    for i, cls in enumerate(allowed):
        try:
            gate.authorize(action_class=cls, purpose="run-probe",
                           nonce=f"{run_id}:allow:{i}", hitl_approved=cls in hitl)
            _seal("nazelo.action.gate.authorized", {"action_class": cls})
        except _Denied as exc:  # a declared class MUST authorise — fail-closed
            raise TrustError(
                f"action gate refused a DECLARED class {cls!r}: {exc}") from exc

    # Negative control: a class the permit did not declare is refused.
    probe_cls = "__nazelo.action.probe.undeclared__"
    try:
        gate.authorize(action_class=probe_cls, purpose="adversarial",
                       nonce=f"{run_id}:deny")
    except _Denied as exc:
        d = {"action_class": probe_cls, "reason": "not_in_permit", "message": str(exc)}
        denials.append(d)
        _seal("nazelo.action.gate.blocked", d)

    # Negative control: each HITL class invoked WITHOUT approval is refused.
    for i, cls in enumerate(hitl):
        try:
            gate.authorize(action_class=cls, purpose="hitl-probe",
                           nonce=f"{run_id}:hitl:{i}", hitl_approved=False)
        except _Denied as exc:
            d = {"action_class": cls, "reason": "hitl_required", "message": str(exc)}
            denials.append(d)
            _seal("nazelo.action.gate.blocked", d)
    return denials


def _governance_scope(domain: str, rules: dict) -> str:
    """Human-readable completeness scope naming what the domain held the workload
    to — the declared set, so a verifier reads exactly what was governed."""
    if domain == "filesystem":
        return (f"filesystem held to declared paths (read: "
                f"{', '.join(rules.get('read', [])[:6]) or '(none)'}; write: "
                f"{', '.join(rules.get('write', [])[:6]) or '(none)'}; "
                f"default {rules.get('default_policy', 'DENY')})")
    if domain == "process":
        return (f"process held to declared binaries "
                f"({', '.join(rules.get('allowed_binaries', [])[:6]) or '(none)'}; "
                f"spawn={'yes' if rules.get('allow_spawn') else 'no'}; "
                f"env {', '.join(rules.get('env_allow', [])[:6]) or '(none)'})")
    if domain == "secrets":
        return (f"secrets held to declared refs "
                f"({', '.join(rules.get('allowed_refs', [])[:6]) or '(none)'})")
    if domain == "service_graph":
        edges = rules.get("edges", [])
        pairs = [f"{e.get('from')}->{e.get('to')}" for e in edges[:6]]
        return f"service calls held to the declared graph ({', '.join(pairs) or '(none)'})"
    if domain == "actions":
        allowed = [c.get("action_class") for c in rules.get("allowed", []) if c.get("action_class")]
        return f"actions held to declared classes ({', '.join(allowed[:8]) or '(none)'})"
    return f"{domain} governance enforced"


def _overlay_transitions_from_chain(evidence_log: Path, scope: _RunScope) -> list:
    """Scan the sealed chain for JAQ overlay transitions (``OVERLAY_APPLIED`` /
    ``OVERLAY_EXPIRED`` / ``OVERLAY_RENEWED``) that PimaTika seals when adaptive
    containment tightens or loosens — so the transitions become part of the
    portable attestation, not just PimaTika's own audit. PimaTika entries carry
    ``payload.event_type`` directly (naZelo entries do not), so this never
    collides with naZelo's sandbox events."""
    transitions: list = []
    for payload, _inner in _run_entries(evidence_log, scope):
        et = payload.get("event_type")
        if et in ("OVERLAY_APPLIED", "OVERLAY_EXPIRED", "OVERLAY_RENEWED"):
            transitions.append({
                "event_type": et,
                "overlay_id": payload.get("overlay_id"),
                "detail": payload.get("decision_detail"),
                "timestamp": payload.get("timestamp"),
            })
    return transitions


def _protocol_blocks_from_chain(evidence_log: Path, scope: _RunScope) -> list:
    """Scan the sealed chain for the enforcer's OT protocol-block evidence
    (``sandbox.protocol.blocked``) so it can be lifted into the attestation."""
    blocks: list = []
    for _payload, inner in _run_entries(evidence_log, scope):
        if inner.get("event") == "sandbox.protocol.blocked":
            blocks.extend((inner.get("details") or {}).get("blocks", []))
    return blocks


def _known_data_classes() -> "set[str]":
    """The class names the enforcing side can actually detect.

    Asked of naZelo rather than listed here: a vertical registers its own
    classes at import, and a copy of the list would go stale the first time one
    did.
    """
    from nazelo.data_classes import known_classes

    return set(known_classes())


def _l7_policy_from_permit(
    permit_path: Path, allowed_targets: "set[str]", *, permit_yaml: Optional[str] = None,
    resolve=None, tls: str = "terminate",
) -> "tuple[Optional[dict], Optional[tuple]]":
    """Build the proxy's per-host policy from the permit's usage_contracts, per the
    target SCHEME: ``https``/``grpc`` become a TLS policy in the *tls* mode
    (``terminate``: decrypted, method and body seen; ``sni``: host enforced,
    method unseen), ``http`` an HTTP policy (method + payload seen), and an OT
    scheme (``modbus``/``s7``/``mqtt``/…) its protocol parser — never a guess from
    the port. An unknown scheme maps to itself, so the proxy fails closed.

    **Why the permit is read here and not PimaTika's translation.** The eBPF
    allow-list comes from the verified translator, and having L7 come from the
    same compiled source would guarantee the two agree. It cannot today: the
    translation carries host, port and transport, and drops the SCHEME — so a
    builder on top of it can only guess ``modbus`` from port 502, which is the
    one thing this must never do; a second builder that did exactly that was
    deleted without ever being called. Route L7 through the translator the day the translation carries the
    scheme, and not before.

    **``allowed_targets`` is required, and it is the security boundary.** Under
    ``--l7`` the eBPF allow-list is reduced to the proxy address alone, so the
    kernel no longer decides which hosts the workload may reach — this map
    does, and an unlisted host gets the deny-all default. A contract PimaTika
    REFUSED, or one the service graph dropped, must therefore not appear here:
    reading the permit alone would put every declared contract in the map, and
    turning ``--l7`` on would widen egress to exactly the targets the policy
    engine had just denied. It is a required argument rather than an
    optional filter so that a caller cannot omit it.

    Returns ``(policy, reason)``. ``reason`` is a ``(code, detail)`` pair when
    there is nothing to interpose, so the caller can refuse instead of running
    unenforced — and can say WHICH of the three it was. A permit that cannot be
    read and a permit that declares no contracts are different problems with
    different fixes, and collapsing both to "nothing to do" is how ``--l7``
    became a silent no-op.

    **The destination is the signed one, port and address included.** Each
    policy carries its contract's port and transport — from the same verified
    parser that builds the kernel rules — and the addresses its host resolves
    to NOW, before anything runs. The proxy connects to those and no others, so
    an allowed host is not every service on that host, and a resolver that
    answers differently mid-run is not followed. The map is ``{host: (policy,
    …)}``: one host may carry several contracts, told apart by port.

    **What the proxy cannot interpose is refused** (``not_interposable``), not
    left to fail at run time: a UDP contract (the proxy speaks TCP), a literal
    address (the hosts file redirects names only, so the bypass lock would drop
    the connection), and two contracts on one port whose protocol names no host
    (Modbus, S7, MQTT — the proxy could not tell which was meant)."""
    import yaml as _yaml
    from urllib.parse import urlparse

    from nazelo.l7_integration import resolve_approved_addresses
    from nazelo.l7_proxy import OT_PROTOCOLS, HostPolicy, TlsMode, protocol_for_scheme
    from nazelo.ot_operations import unknown_operations
    from pimatika_nazelo.translate import contracts_to_targets

    resolve = resolve or resolve_approved_addresses

    try:
        # ``permit_yaml``: the bytes PimaTika verified, which a run always passes.
        # The path is read only by a caller that has nothing verified to hand.
        text = permit_yaml if permit_yaml is not None else Path(permit_path).read_text()
        doc = _yaml.safe_load(text) or {}
    except OSError as exc:
        return None, ("permit_unreadable", f"{permit_path} could not be read ({exc}).")
    except _yaml.YAMLError as exc:
        return None, ("permit_not_yaml", f"{permit_path} is not valid YAML ({exc}).")
    contracts = (doc.get("intent_profile") or {}).get("usage_contracts") or []
    policy: dict = {}
    declared = 0
    known_classes = _known_data_classes()
    undetectable: dict = {}
    unknown_ops: dict = {}
    bad_channel: dict = {}
    no_termination: dict = {}
    not_interposable: list = []
    nameless_on_port: dict = {}
    for c in contracts:
        target = c.get("target")
        if not target:
            continue
        u = urlparse(target)
        host = u.hostname
        if not host:
            # Not a usable contract at all — counted as absent, not as refused.
            continue
        declared += 1
        # The policy engine's verdict, not the permit's wish. `decisions` already
        # carries the service graph's narrowing, so this one test covers both.
        if target not in allowed_targets:
            continue
        # A class nothing can detect is governance that never fires. The permit
        # accepts any non-empty string here, so `blocked_data_classes:
        # ["financial"]` reads like a rule and enforces nothing — the proxy
        # lower-cases both sides and simply never matches. Collected across
        # every contract rather than refused on the first: an operator fixing
        # one name at a time, re-running to find the next, is a worse tool than
        # one that hands them the whole list. Spelled as they wrote it, so the
        # name in the message is the one to search for in the file.
        bad = [
            str(name) for name in (c.get("blocked_data_classes") or ())
            if str(name).strip().lower() not in known_classes
        ]
        if bad:
            undetectable[target] = bad
        methods = tuple(c.get("allowed_methods") or ())
        # An operation no protocol has is a rule that never matches: for an OT
        # target, `allowed_methods` names its operations, and a misspelt one
        # would leave the target allowed nothing the operator meant.
        bad_ops = unknown_operations(protocol_for_scheme(u.scheme), methods)
        if bad_ops:
            unknown_ops[target] = bad_ops
        proto = protocol_for_scheme(u.scheme)
        channel, wrong, unterminable = _opcua_channel_terms(c, proto)
        if wrong:
            bad_channel[target] = wrong
        if unterminable:
            no_termination[target] = unterminable
        max_kb = c.get("max_payload_kb")
        max_bytes = int(max_kb) * 1024 if max_kb else None
        rate = c.get("max_rate_per_min")
        schema = c.get("body_schema")
        fields = c.get("allowed_fields")
        fields = tuple(fields) if fields else None
        blocked_cls = c.get("blocked_data_classes")
        blocked_cls = tuple(blocked_cls) if blocked_cls else None
        # Port and transport from the verified parser the kernel rules use, so
        # the proxy and the eBPF view of a contract are the same destination.
        compiled = contracts_to_targets([{"name": target, "target": target}])
        if not compiled.targets:
            not_interposable.append(
                f"{target} (no port and transport the proxy can name: "
                f"{'; '.join(compiled.skipped) or 'not compiled'})")
            continue
        dest = compiled.targets[0]
        if dest.transport != "tcp":
            not_interposable.append(f"{target} ({dest.transport.upper()}; the proxy speaks TCP)")
            continue
        if dest.is_literal_ip:
            not_interposable.append(
                f"{target} (a literal address: only a name can be pointed at the proxy)")
            continue
        if proto in OT_PROTOCOLS:
            nameless_on_port.setdefault(dest.port, []).append(target)
        # `purpose` and `data_class` are carried even though the stream proxy
        # never reads them: `ActionGate.authorize` does, and it is the only
        # thing that can close them — no byte inspection sees a purpose.
        common = dict(host=host, allowed_methods=methods, max_payload_bytes=max_bytes,
                      max_rate_per_min=int(rate) if rate else None,
                      body_schema=schema, allowed_fields=fields,
                      blocked_data_classes=blocked_cls,
                      purpose=c.get("purpose") or None,
                      data_class=c.get("data_class") or None,
                      **channel,
                      port=dest.port, transport=dest.transport,
                      addresses=tuple(resolve(host, dest.port)))
        if proto == "tls":
            pol = HostPolicy(protocol="tls", tls_mode=TlsMode(tls), **common)
        else:
            pol = HostPolicy(protocol=proto, **common)
        policy[host] = policy.get(host, ()) + (pol,)
    for port, targets in sorted(nameless_on_port.items()):
        if len(targets) > 1:
            not_interposable.append(
                f"{', '.join(targets)} (share port {port} and their protocol "
                "names no host, so the proxy cannot tell them apart)")
    if not_interposable:
        return None, (
            "not_interposable",
            f"{permit_path}: the L7 proxy cannot stand in front of "
            + "; ".join(not_interposable) + ".",
        )
    if unknown_ops:
        listing = "; ".join(
            f"{target} allows {', '.join(names)}"
            for target, names in sorted(unknown_ops.items())
        )
        return None, (
            "unknown_operation",
            f"{permit_path}: these contracts allow operations their protocol does not "
            f"have, so the rules would never match — {listing}. Name an operation "
            "(read_holding_registers) or its code (fc:3).",
        )
    if bad_channel:
        listing = "; ".join(
            f"{target}: {', '.join(names)}" for target, names in sorted(bad_channel.items()))
        return None, (
            "invalid_channel_terms",
            f"{permit_path}: these contracts name OPC UA channel terms nothing could "
            f"match — {listing}. A thumbprint is the SHA-1 of the DER certificate, "
            f"40 hex digits; a security policy is one of {', '.join(_OPCUA_POLICIES)}.",
        )
    if no_termination:
        listing = "; ".join(
            f"{target}: {'; '.join(names)}"
            for target, names in sorted(no_termination.items()))
        return None, (
            "unterminable_channel",
            f"{permit_path}: these contracts ask the proxy to terminate their OPC UA "
            f"channel and it could not — {listing}. Terminated, the proxy holds "
            "the channel's keys and decides each request on its service; relayed, "
            "an encrypted request is sealed as unobserved.",
        )
    if undetectable:
        listing = "; ".join(
            f"{target} blocks {', '.join(names)}"
            for target, names in sorted(undetectable.items())
        )
        return None, (
            "unknown_data_class",
            f"{permit_path}: nothing can detect the data class(es) these contracts "
            f"block, so the rules would never fire — {listing}. Detectable "
            f"classes: {', '.join(sorted(known_classes))}.",
        )

    if not policy:
        if declared:
            return None, (
                "all_contracts_refused",
                f"{permit_path} declares {declared} usage contract(s) and the "
                "policy engine allowed none of them, so the proxy would admit "
                "nothing. Run without --l7 to see the refusals sealed.",
            )
        return None, (
            "no_usage_contracts",
            f"{permit_path} declares no usage contract with a target host, so the "
            "proxy would have nothing to enforce.",
        )
    return policy, None


#: The security policies OPC UA defines, by the name after the URI's `#`.
_OPCUA_POLICIES = ("None", "Basic128Rsa15", "Basic256", "Basic256Sha256",
                   "Aes128_Sha256_RsaOaep", "Aes256_Sha256_RsaPss")


def _opcua_channel_terms(contract: dict, protocol: str) -> "tuple[dict, list, list]":
    """The OPC UA channel terms of *contract* for its HostPolicy, the ones
    nothing could ever match — a misspelt policy, a thumbprint that is not 40
    hex digits — and the reasons a termination it asks for could not happen.

    Like an unknown operation, such a term reads as a rule and governs nothing,
    so the run refuses it rather than carrying it."""
    terms: dict = {}
    wrong: list = []
    policies = tuple(str(p) for p in contract.get("security_policies") or ())
    for p in policies:
        if p.rpartition("#")[2] not in _OPCUA_POLICIES:
            wrong.append(f"security policy {p}")
    if policies:
        terms["security_policies"] = policies
    for key in ("client_thumbprints", "server_thumbprints"):
        prints = tuple(str(t).strip().lower() for t in contract.get(key) or ())
        for t in prints:
            if len(t) != 40 or any(ch not in "0123456789abcdef" for ch in t):
                wrong.append(f"{key[:-1].replace('_', ' ')} {t}")
        if prints:
            terms[key] = prints
    if not contract.get("terminate_channel"):
        return terms, wrong, []
    terms["opcua_terminate"] = True
    return terms, wrong, _unterminable(protocol, policies,
                                       terms.get("server_thumbprints", ()))


def _unterminable(protocol: str, policies: tuple, server_thumbprints: tuple) -> list:
    """Why a contract asking for a terminated channel could not have one.

    Each is a rule that reads as governance and would never fire, so the run
    refuses rather than carrying it: a run whose contract says ``terminate_channel``
    and whose requests are all sealed "unseen" is the outcome to make impossible."""
    from nazelo.opcua_secure_channel import TERMINATING_POLICIES

    reasons = []
    if protocol != "opcua":
        reasons.append(f"it is a {protocol} target, which has no OPC UA channel "
                       "to terminate")
    elif policies and not any(p.rpartition("#")[2] in TERMINATING_POLICIES
                              for p in policies):
        reasons.append(
            "the only security policies it allows are ones the proxy does not "
            f"open ({', '.join(policies)}); it can terminate "
            + ", ".join(sorted(p for p in TERMINATING_POLICIES if "#" not in p)))
    if protocol == "opcua" and not server_thumbprints:
        reasons.append(
            "it names no server_thumbprints, so the proxy would have no way to "
            "know which server it opens its own channel to")
    return reasons


def _l7_decisions_from_chain(evidence_log: Path, scope: _RunScope) -> list:
    """Scan the sealed chain for the stream proxy's L7 decisions
    (``sandbox.l7.decision``) so they can be lifted into the attestation."""
    decisions: list = []
    for _payload, inner in _run_entries(evidence_log, scope):
        if inner.get("event") == "sandbox.l7.decision":
            decisions.extend((inner.get("details") or {}).get("decisions", []))
    return decisions


def _protocol_enforced_assertion(*, run_id, artifact_digest, blocks):
    """An Enforced ``protocol.enforced`` assertion: the enforcer blocked and
    sealed forbidden protocol operations (Modbus/S7/… function codes). This is
    the OT differentiator, lifted into the portable attestation."""
    summary = ", ".join(
        f"{b.get('protocol')}:fc={b.get('function_code')}(x{b.get('blocked_ops')})"
        for b in blocks[:8]
    )
    return validate(Assertion(
        assertion_type="protocol.enforced",
        version=1,
        subject=Subject(run_id=run_id, artifact_digest=artifact_digest),
        source_identity=SourceIdentity(component="nazelo"),
        observation_mode=ObservationMode.ENFORCED,
        completeness_scope=(
            "forbidden protocol operations the enforcer blocked and sealed: "
            + (summary or "(none)")
        ),
        enforcement_status=EnforcementStatus.ENFORCED,
    ))


def _l7_enforced_assertion(*, run_id, artifact_digest, decisions):
    """An Enforced ``l7.enforced`` assertion: the userspace stream proxy applied
    the contract's L7 semantics (method, payload size) and sealed each decision.

    The transversal rule applies: if ANY decision saw the boundary but not the
    semantics (a TLS host under SNI-only mode, where the method is unseeable
    without termination), the assertion is sealed ``observation_status:
    unavailable`` — so a run cannot reach Attested while claiming L7 enforcement
    it could not actually observe."""
    blocked = [d for d in decisions if d.get("action") == "block"]
    unseen = any(d.get("observation") == "unavailable" for d in decisions)
    hosts = sorted({d.get("host") for d in decisions if d.get("host")})
    summary = ", ".join(
        f"{d.get('host')}:{d.get('method') or d.get('protocol')}->{d.get('action')}"
        for d in (blocked or decisions)[:8]
    )
    return validate(Assertion(
        assertion_type="l7.enforced",
        version=1,
        subject=Subject(run_id=run_id, artifact_digest=artifact_digest),
        source_identity=SourceIdentity(component="nazelo"),
        observation_mode=ObservationMode.ENFORCED,
        completeness_scope=(
            f"L7 contract enforced by the proxy on {', '.join(hosts) or '(none)'}"
            f"; {len(blocked)} blocked: " + (summary or "(none)")
            + ("; some hosts TLS-unseen (method sealed unavailable)" if unseen else "")
        ),
        enforcement_status=EnforcementStatus.ENFORCED,
        observation_status=(OBSERVATION_UNAVAILABLE if unseen else None),
    ))


def _containment_enforced_assertion(*, run_id, artifact_digest, transitions):
    """An Enforced ``containment.enforced`` assertion: adaptive containment (JAQ)
    tightened the policy under drift and PimaTika sealed each transition. This
    lifts the "restrict before kill, with proof" loop into the portable
    attestation — a verifier replays WHEN the policy tightened and loosened."""
    applied = [t for t in transitions if t["event_type"] in ("OVERLAY_APPLIED", "OVERLAY_RENEWED")]
    expired = [t for t in transitions if t["event_type"] == "OVERLAY_EXPIRED"]
    ids = sorted({t.get("overlay_id") for t in transitions if t.get("overlay_id")})
    return validate(Assertion(
        assertion_type="containment.enforced",
        version=1,
        subject=Subject(run_id=run_id, artifact_digest=artifact_digest),
        source_identity=SourceIdentity(component="pimatika"),
        observation_mode=ObservationMode.ENFORCED,
        completeness_scope=(
            f"adaptive containment overlays sealed this run: "
            f"{len(applied)} applied, {len(expired)} expired "
            f"({', '.join(ids) or 'none'}) — rights reduced under drift, "
            f"never widened, time-bound"
        ),
        enforcement_status=EnforcementStatus.ENFORCED,
    ))


def _egress_scope(l7_interposed: bool) -> str:
    """What ``egress.enforced`` covers, said where a verifier reads it.

    The kernel filter allows or drops a connection by its destination (host,
    port, transport). A permit's methods and payload sizes are only applied to the
    traffic by the L7 proxy, under ``--l7``. Without it they were decided once,
    for the declared intents, and never applied to what the workload sent — and
    an assertion carrying the permit's digest and no word on that reads as though
    the whole contract was held.
    """
    if l7_interposed:
        return ("egress on the sandbox interface during the run: destinations by "
                "the kernel filter, requests by the L7 proxy (see l7.enforced)")
    return ("egress destinations (host, port) on the sandbox interface during the "
            "run; request methods and payload sizes were not inspected (run with "
            "--l7 to enforce them)")


def _build_statement(run_cfg: "TrustRun", outcome: "TrustResult", *,
                     artifact_digest: Optional[str], egress_governed: bool, permit_digest, extra_assertions=(),
                     egress_evidence_available=True, run_conditions=None) -> dict:
    """Build the in-toto statement (with the receipt taken from ``outcome`` —
    ``None`` before the witness cosigns). The witness commits to a digest of THIS
    statement (receipt stripped), so it must be built before cosigning.

    Fail-closed: an attestation must bind to the artifact it is about, so
    ``artifact_digest`` is required — a run about nothing cannot be attested.
    It is the digest ``--code`` was verified to have, or else the one the
    caller asserted."""
    if not artifact_digest:
        raise TrustError(
            "--intoto requires --code (or --artifact-digest): a runtime-enforcement "
            "attestation must bind to the artifact it is about."
        )
    if run_conditions is None:
        # The statement names the artifact and the policy its assertions are
        # about: a verifier refuses an assertion bound to a policy the
        # statement does not name.
        run_conditions = {"artifact_digest": artifact_digest, "policy_digest": permit_digest,
                          "posture_profile": run_cfg.posture_profile or None,
                          "backend": outcome.backend}
    assertions = _build_run_assertions(
        run_id=outcome.run_id,
        artifact_digest=artifact_digest,
        egress_governed=egress_governed,
        permit_digest=permit_digest,
        egress_evidence_available=egress_evidence_available,
        # A run asked for --l7 either interposes the proxy or refuses to start.
        l7_interposed=bool(run_cfg.l7),
    ) + list(extra_assertions)
    assertions = _witnessed(assertions, outcome)
    return runtime_enforcement_statement(
        run_id=outcome.run_id,
        assertions=assertions,
        assurance_ceiling=outcome.assurance_ceiling,
        witness_status=outcome.witness_status,
        certification=None,
        chain_head=outcome.chain_head,
        witness_receipt=outcome.witness_receipt,
        run_conditions=run_conditions,
        workload_status=outcome.workload_status,
        adversarial=outcome.adversarial,
        chain_span=outcome.chain_span,
    )


def _witnessed(assertions: list, outcome: "TrustResult") -> list:
    """The assertions as the independent witness of an attested run makes them.

    The class of an assertion is derived, never claimed: an enforced one,
    whose evidence was complete, reaches ``attested`` only when it is
    externally witnessed in a run with a posture (``derive_assurance_class``).
    The run's witness is known before it cosigns, so each eligible assertion
    is re-derived with it HERE, before the statement the witness commits to is
    built — left at ``enforced``, every assertion stayed below the ceiling the
    run announced, and the verifier refused the proof it was handed. Whether
    the witness's receipt verifies stays the verifier's to decide.

    Only for a run whose own ceiling is attested, and only with an
    independent witness: a local one is never external.
    """
    if outcome.assurance_ceiling != AssuranceClass.ATTESTED.value \
            or not (outcome.witness_id and outcome.witness_independent):
        return assertions
    witness = WitnessStatus.external(outcome.witness_id)
    posture_present = any(a.assertion_type.startswith("posture.") for a in assertions)
    out = []
    for a in assertions:
        if (a.observation_mode is ObservationMode.ENFORCED
                and a.enforcement_status is EnforcementStatus.ENFORCED
                and a.observation_status != OBSERVATION_UNAVAILABLE):
            a = validate(dataclasses.replace(a, witness_status=witness, assurance_class=None),
                         posture_present=posture_present)
        out.append(a)
    return out


def dsse_path_for(statement_path) -> Path:
    """Where ``--sign`` writes the DSSE envelope of *statement_path*:
    ``out.json`` → ``out.json.dsse``.

    ``run --sign`` wrote ``out.dsse`` while ``verify`` looked for
    ``out.json.dsse``, so a relying party following the defaults was told
    there was no envelope. One name now, used by both."""
    return Path(str(statement_path) + ".dsse")


def find_dsse(statement_path) -> Optional[Path]:
    """The DSSE envelope beside *statement_path*: ``out.json.dsse``, else the
    ``out.dsse`` an earlier ``run --sign`` wrote. ``None`` when neither exists."""
    for candidate in (dsse_path_for(statement_path), Path(statement_path).with_suffix(".dsse")):
        if candidate.exists():
            return candidate
    return None


def _outputs(run_cfg: "TrustRun") -> list:
    """Every file a run writes beside its chain, the DSSE envelope under both
    names it has had (``out.json.dsse`` now, ``out.dsse`` before)."""
    out = []
    if run_cfg.intoto_out is not None:
        out += [run_cfg.intoto_out, dsse_path_for(run_cfg.intoto_out),
                Path(run_cfg.intoto_out).with_suffix(".dsse")]
    out += [p for p in (run_cfg.eat_out, run_cfg.otlp_out) if p is not None]
    return out


def _clear_outputs(run_cfg: "TrustRun") -> None:
    """Remove what a previous run left at this run's output paths.

    A run that ends without a statement — not sealed, refused, stopped by
    naZelo — must leave no statement behind: a pipeline that verifies
    ``out.json`` after the run would otherwise verify the PREVIOUS run's
    proof and pass."""
    for p in _outputs(run_cfg):
        try:
            Path(p).unlink()
        except FileNotFoundError:
            pass
        except IsADirectoryError as exc:
            raise TrustError(f"{p} is a directory, not an output file. Nothing ran.") from exc


def _write_statement(run_cfg: "TrustRun", statement: dict) -> None:
    """Write the statement and (when asked) DSSE-sign it and emit the EAT token."""
    run_cfg.intoto_out.parent.mkdir(parents=True, exist_ok=True)
    run_cfg.intoto_out.write_text(json.dumps(statement, indent=2) + "\n")
    if run_cfg.sign_intoto:
        _sign_intoto(run_cfg.intoto_out, run_cfg.litatoli_binary)
    if run_cfg.eat_out is not None:
        _emit_eat(run_cfg, statement)
    if run_cfg.otlp_out is not None or run_cfg.otlp_url:
        _emit_otlp(run_cfg, statement)


def _resolve_eat_key(eat_key: Optional[str]) -> str:
    """The Ed25519 key that signs the EAT — the SAME producer identity as the
    chain: an explicit seed/file, else `$LITATOLI_ED25519_KEY_FILE`, else the
    default litatoli key path. Fail-closed: raise if none is found."""
    import os

    candidates = [eat_key, os.environ.get("LITATOLI_ED25519_KEY_FILE"),
                  str(Path.home() / ".config" / "litatoli" / "ed25519.key")]
    for c in candidates:
        if c and (os.path.exists(c) or (len(c) == 64 and all(
                ch in "0123456789abcdefABCDEF" for ch in c))):
            return c
    raise TrustError(
        "--eat needs the producer Ed25519 key to sign the token; set --eat-key, "
        "$LITATOLI_ED25519_KEY_FILE, or provision ~/.config/litatoli/ed25519.key.")


def _emit_otlp(run_cfg: "TrustRun", statement: dict) -> None:
    """Project the run into OTLP/JSON and write it and/or POST it — best-effort,
    non-authoritative. A failure here never affects the run's outcome."""
    from datetime import datetime, timezone

    from .otlp import post_otlp, run_to_otlp

    try:
        at_ns = int(datetime.now(timezone.utc).timestamp() * 1_000_000_000)
        otlp = run_to_otlp(statement, run_cfg.evidence_log, at_ns=at_ns,
                           disclosure=run_cfg.otlp_disclosure)
        if run_cfg.otlp_out is not None:
            run_cfg.otlp_out.parent.mkdir(parents=True, exist_ok=True)
            run_cfg.otlp_out.write_text(json.dumps(otlp, indent=2) + "\n")
        if run_cfg.otlp_url:
            post_otlp(otlp, run_cfg.otlp_url)
    except Exception:  # noqa: BLE001 — a non-authoritative export never fails a run
        import logging
        logging.getLogger(__name__).warning(
            "OTLP export failed (non-authoritative)", exc_info=True)


def _emit_eat(run_cfg: "TrustRun", statement: dict) -> None:
    """Project the statement into an EAT-as-JWT posture token and write it."""
    from datetime import datetime, timezone

    from .eat import encode_eat_jwt, posture_eat_claims

    key = _resolve_eat_key(run_cfg.eat_key)
    claims = posture_eat_claims(
        statement, issued_at=int(datetime.now(timezone.utc).timestamp()))
    token = encode_eat_jwt(claims, key)
    run_cfg.eat_out.parent.mkdir(parents=True, exist_ok=True)
    run_cfg.eat_out.write_text(token + "\n")


def _emit_intoto(run_cfg: "TrustRun", outcome: "TrustResult", *,
                 egress_governed: bool, permit_digest, extra_assertions=(),
                 egress_evidence_available=True, run_conditions=None) -> None:
    """Convenience: build then write. The witness-cosign path in ``run`` builds
    the statement separately so the witness can commit to its digest BEFORE the
    receipt is inserted; callers that emit without a witness use this."""
    statement = _build_statement(
        run_cfg, outcome, artifact_digest=run_cfg.artifact_digest,
        egress_governed=egress_governed, permit_digest=permit_digest,
        extra_assertions=extra_assertions,
        egress_evidence_available=egress_evidence_available,
        run_conditions=run_conditions)
    _write_statement(run_cfg, statement)


def _sign_intoto(statement_path: Path, binary: Optional[str]) -> Path:
    """DSSE-sign the statement into ``<statement>.dsse`` (:func:`dsse_path_for`)
    via litatoli. Fail-closed: a missing binary or signing key is an error,
    never a silently-unsigned pass."""
    bin_path = _resolve_litatoli_binary(binary)
    if not bin_path:
        raise TrustError(
            "--sign needs the litatoli binary to DSSE-sign the attestation, but it "
            "was not found (PATH / $NAZELO_TRUST_LITATOLI_BINARY)."
        )
    dsse = dsse_path_for(statement_path)
    proc = subprocess.run(
        [bin_path, "sign-attestation",
         "--statement", str(statement_path), "--out", str(dsse)],
        capture_output=True, text=True,
    )
    if proc.returncode != 0:
        detail = (proc.stdout or proc.stderr or "").strip()
        raise TrustError(
            f"DSSE signing failed (litatoli sign-attestation): {detail} — configure "
            "an Ed25519 key (litatoli keygen / LITATOLI_ED25519_KEY[_FILE]) or drop --sign."
        )
    return dsse


def _chain_head(evidence_log: Path) -> Optional[str]:
    """The blake3 signature of the chain's last entry, or None if unreadable.

    Pinning this with ``verify-chain --expected-head`` is what catches entries
    truncated from the END — a plain verify leaves the remainder consistent.
    """
    import json as _json

    try:
        last = None
        with open(evidence_log, encoding="utf-8") as fh:
            for line in fh:
                if line.strip():
                    last = line
        if last:
            return _json.loads(last).get("blake3_signature")
    except (OSError, ValueError):
        pass
    return None


def _drive_jaq(run_cfg: "TrustRun", enforcer, decisions, scope: _RunScope,
               run_id: str) -> None:
    """Drive one run's JAQ loop against the run's own enforcer, so any overlay
    seals OVERLAY_APPLIED/EXPIRED into THIS chain (which the attestation then
    lifts as containment.enforced).

    This POST-HOC path runs only when the LIVE driver did not tick (no governed
    egress, so there is no live eBPF filter to re-attach — or a mock backend in a
    test). The default reconfigure is therefore a genuine no-op, NOT a stub
    masking a missing capability: there is simply nothing to re-program when the
    run has no egress filter. When egress IS governed, the live driver
    (``_make_jaq_live``) does the real atomic re-attach mid-run and this path is
    skipped. ``jaq_telemetry`` defaults to this run's allowed decisions.

    Fail-soft: JAQ is best-effort *tightening*; if it errors, the base permit policy
    still fully holds, so an exception here never fails the run."""
    try:
        import pimatika

        from .jaq import DriftBaseline, JaqController

        baseline = run_cfg.jaq_baseline or DriftBaseline(60, 60_000, 1024)
        reconfigure = run_cfg.jaq_reconfigure or (lambda overlay: None)
        ctl = JaqController(enforcer=enforcer,
                            accumulator=pimatika.DriftAccumulator(),
                            baseline=baseline, reconfigure=reconfigure,
                            signing_key_hex=run_cfg.signing_key_hex,
                            run_id=run_id)
        # Telemetry, best first: the ENFORCER's real allowed-egress volume the
        # backend sealed (eBPF egress_allowed counter), mapped to the permit target.
        # Falls back to one unit per allowed decision only when no real volume was
        # sealed (no egress governed, or the counter was unavailable).
        real = _allowed_egress_from_chain(run_cfg.evidence_log, scope)
        if real:
            # Map the sealed volume (keyed by host/IP) onto the decision target
            # strings JAQ evaluates, so record() and evaluate() share a key.
            from urllib.parse import urlparse as _up
            host_to_target = {}
            for d in decisions:
                t = d.get("target")
                if t:
                    host_to_target[_up(t).hostname or t] = t
            for key, kb in real.items():
                ctl.record(host_to_target.get(key, key), kb)
        else:
            for d in decisions:
                if d.get("allowed") and d.get("target"):
                    ctl.record(d["target"], 1)
        if run_cfg.jaq_telemetry is not None:
            run_cfg.jaq_telemetry(ctl)          # privileged live telemetry (injected)
        for target in sorted({d.get("target") for d in decisions if d.get("allowed")}):
            if target:
                ctl.evaluate(target)            # tighten if drifted (seals OVERLAY_APPLIED)
        ctl.tick()                              # expire if due (seals OVERLAY_EXPIRED)
    except Exception:  # noqa: BLE001 — best-effort; the base policy always holds
        pass


def _make_jaq_live(run_cfg: "TrustRun", enforcer, decisions, base_rules, run_id: str):
    """Build a LIVE JAQ driver called on a timer WHILE the workload runs.

    Each tick samples the enforcer's real allowed-egress volume (the eBPF
    ``egress_allowed`` counter), feeds the drift accumulator, and — on drift —
    applies a signed containment overlay whose reconfigure ATOMICALLY re-attaches
    the eBPF allow-list to ``permit ∩ Overlay`` (no bypass window). Expiry restores
    the base. Returns ``(tick, controller_holder)``; the holder exposes the
    controller once the first tick has built it (bound to this run's sandbox).

    Fail-soft: a tick that errors never affects the run (the base permit holds)."""
    import pimatika

    from .jaq import DriftBaseline, JaqController, reduced_rules

    baseline = run_cfg.jaq_baseline or DriftBaseline(60, 60_000, 1024)
    from urllib.parse import urlparse as _up
    host_to_target = {}
    for d in decisions:
        t = d.get("target")
        if t:
            host_to_target[_up(t).hostname or t] = t
    holder = {"ctl": None, "last": {}}

    def tick(sandbox_id: str, netns_pid: int, ctrl) -> None:
        if holder["ctl"] is None:
            def _reconfigure(overlay) -> None:
                rules = (list(base_rules) if overlay is None
                         else reduced_rules(base_rules, overlay))
                ctrl.reconfigure(sandbox_id, netns_pid, tuple(rules))
            holder["ctl"] = JaqController(
                enforcer=enforcer, accumulator=pimatika.DriftAccumulator(),
                baseline=baseline, reconfigure=_reconfigure,
                signing_key_hex=run_cfg.signing_key_hex, run_id=run_id)
        ctl = holder["ctl"]
        # Live telemetry: map the counter's dst IP back to the permit target.
        counts = ctrl.allowed_egress_counts(sandbox_id)      # {ip: bytes}
        ip_to_host = {}
        report = getattr(ctrl, "resolved_hosts", None)
        if report:
            for host, ips in (report(sandbox_id) or {}).items():
                for ip in ips:
                    ip_to_host[ip] = host
        # The counter is CUMULATIVE; record only the DELTA since the last sample,
        # so drift is judged on the rate of NEW egress and a tightened target
        # (whose bytes stop growing) does not re-trigger every tick.
        last = holder["last"]
        targets = set()
        for ip, nbytes in counts.items():
            delta = nbytes - last.get(ip, 0)
            last[ip] = nbytes
            if delta <= 0:
                continue
            target = host_to_target.get(ip_to_host.get(ip, ip), ip_to_host.get(ip, ip))
            ctl.record(target, max(1, delta // 1024))
            targets.add(target)
        for target in targets:
            ctl.evaluate(target)     # tighten if drifted -> live atomic re-attach
        ctl.tick()                   # expire if due -> restore base

    return tick, holder


def _allowed_egress_from_chain(evidence_log: Optional[Path], scope: _RunScope) -> dict:
    """The enforcer's sealed allowed-egress volume, ``{host_or_ip: kb}``, summed
    across ``sandbox.egress.allowed`` events. Prefers the resolved host name over
    the raw IP so JAQ keys on the permit target. ``{}`` when none was sealed."""
    out: dict = {}
    if evidence_log is None:
        return out
    for _payload, inner in _run_entries(evidence_log, scope):
        if inner.get("event") != "sandbox.egress.allowed":
            continue
        for v in (inner.get("details") or {}).get("volumes", []):
            key = v.get("host") or v.get("dst")
            nbytes = v.get("bytes") or 0
            if key and nbytes:
                try:
                    out[key] = out.get(key, 0) + max(1, int(nbytes) // 1024)
                except (TypeError, ValueError):
                    continue
    return out


def _verify_workload(enforcer, code, config, dependencies) -> dict:
    """Compare the paths about to run with the digests the permit signed.

    PimaTika does the comparison (``PimatikaEnforcer.verify_workload``), on the
    permit it has already verified; this only carries the paths there and reads
    the report back. A report with ``ok`` false refuses the run upstream.
    """
    import json as _json

    if enforcer is None or not hasattr(enforcer, "verify_workload"):
        raise TrustError(
            "comparing the workload with the permit needs a pimatika that provides "
            "PimatikaEnforcer.verify_workload; upgrade pimatika."
        )
    return _json.loads(enforcer.verify_workload(
        str(code),
        str(config) if config is not None else None,
        str(dependencies) if dependencies is not None else None,
    ))


#: The effective decision on a target once the run's own rules are applied
#: after PimaTika's — sealed beside PimaTika's verdict, never over it.
EFFECTIVE_DECISION_EVENT = "nazelo.policy.effective"


def narrow_by_service_graph(doc: dict, allowed_intents: list, decisions: list,
                            record=None) -> list:
    """The contract-permitted intents this service's signed graph lets through.

    When the permit carries a ``service_graph`` section at all, the workload may
    reach only the targets of ITS OWN out-edges: every other permitted target
    is dropped and its decision turned into a refusal. A service with no
    out-edge — the graph names only others, or lists none — reaches nothing
    its contracts allow; the graph is the topology, and it gives this service
    no way out. Without the section, the contracts stand. Never widens.

    Each decision it overturns keeps PimaTika's verdict (``pimatika_allowed``,
    ``pimatika_reason``), and ``record(event, details)``, when given, is called
    with the effective refusal as :data:`EFFECTIVE_DECISION_EVENT`.
    """
    from . import permit_governance as _gov

    if not _gov.has_service_graph(doc):
        return allowed_intents
    permitted = set(_gov.service_graph_egress_targets(doc))
    kept = [i for i in allowed_intents if i["target"] in permitted]
    dropped = {i["target"] for i in allowed_intents if i["target"] not in permitted}
    for d in decisions:
        if d["target"] in dropped and d["allowed"]:
            # PimaTika's verdict stays, distinct: it is what PimaTika sealed.
            d["pimatika_allowed"] = True
            d["pimatika_reason"] = d.get("reason")
            d["allowed"] = False
            d["reason"] = "service_graph: not an out-edge of this service"
            if record is not None:
                record(EFFECTIVE_DECISION_EVENT, {
                    "target": d["target"], "purpose": d.get("purpose"),
                    "allowed": False, "reason": d["reason"],
                    "pimatika_allowed": True, "pimatika_reason": d["pimatika_reason"],
                })
    return kept


def _run_pimatika(permit_path, run_id, evidence_log, signing_key_hex, probes, audit=True,
                  permit_yaml=None, record=None):
    """The PimaTika brick: load+verify the permit, decide every egress intent.

    Returns ``(permit_digest, decisions, projected_rules, enforcer)``. Each decision is sealed
    by PimaTika's own audit writer into the SAME Litatoli chain (``evidence_log``)
    that naZelo writes to, carrying ``run_id`` and ``permit_digest`` — so one chain,
    one run_id, holds both the semantic decisions and the sandbox lifecycle.

    The ALLOWED contracts are compiled into naZelo ``NetworkRule`` objects by the
    verified ``pimatika_nazelo`` translator — carrying the contract's HOST, PORT
    and transport — so the kernel allow-list is exactly (a subset of) what
    PimaTika permitted, never a hostname opened on every port.
    """
    import json as _json

    try:
        import pimatika
        import yaml
        from pimatika_nazelo.translate import (
            contracts_to_targets,
            translation_to_nazelo_rules,
        )
    except ImportError as exc:  # pragma: no cover — dependency wiring
        raise TrustError(
            "the PimaTika brick needs 'pimatika', 'pimatika-nazelo' and 'pyyaml' "
            f"installed: {exc}"
        ) from exc

    if permit_yaml is None:
        permit_yaml = Path(permit_path).read_text(encoding="utf-8")
    try:
        enforcer = pimatika.PimatikaEnforcer(
            permit_yaml,
            signing_key_hex=signing_key_hex,
            audit=audit,
            evidence_log_path=str(evidence_log) if audit else None,
        )
    except Exception as exc:  # noqa: BLE001 — fail-closed on permit verify
        raise TrustError(
            f"PimaTika refused the permit (bad signature, or no signing key): {exc}"
        ) from exc

    doc = yaml.safe_load(permit_yaml) or {}
    workload = (doc.get("workload_identity") or {}).get("service_name", "nazelo-trust")
    contracts = (doc.get("intent_profile") or {}).get("usage_contracts") or []

    # Intents = the permit's own declared contracts (expected ALLOW) + any probes
    # (typically targets outside the permit, to seal an explicit DENY).
    intents = []
    for c in contracts:
        methods = c.get("allowed_methods") or ["GET"]
        intents.append({
            "target": c["target"], "method": methods[0], "payload_kb": 1,
            "purpose": c.get("purpose", ""), "data_class": c.get("data_class", ""),
        })
    intents.extend(dict(p) for p in probes)

    decisions, allowed_intents = [], []
    for intent in intents:
        # A stable per-intent request_id derived from the run so PimaTika does
        # not warn about a missing one and the decision is idempotency-keyed.
        request_id = "{}:{}:{}".format(
            run_id, intent.get("method", ""), intent["target"])
        request = {
            "run_id": run_id, "request_id": request_id,
            "workload_id": workload, **intent,
        }
        decision = enforcer.check(_json.dumps(request))
        detail = _json.loads(decision.json)
        decisions.append({
            "target": intent["target"],
            "purpose": intent.get("purpose", ""),
            "allowed": bool(decision.allowed),
            "reason": detail.get("decision_reason"),
        })
        if decision.allowed:
            # Hand the verified translator a contract-shaped view; it keeps the
            # target's port + transport and refuses wildcards (subset-safe).
            method = intent.get("method")
            allowed_intents.append({
                "name": intent.get("purpose") or intent["target"],
                "target": intent["target"],
                "allowed_methods": (method,) if method else (),
                "max_payload_kb": intent.get("payload_kb"),
                "purpose": intent.get("purpose"),
                "data_class": intent.get("data_class"),
            })

    # permit V2 decide-model — the service graph NARROWS egress, never widens it.
    allowed_intents = narrow_by_service_graph(doc, allowed_intents, decisions,
                                              record=record)

    # Compile the ALLOWED targets to naZelo rules with host + PORT + transport.
    # A target that cannot be compiled (a wildcard) is skipped, not widened —
    # the kernel view stays a subset of the signed intent.
    translation = contracts_to_targets(allowed_intents)
    projected_rules = (
        translation_to_nazelo_rules(translation) if translation.enforceable else []
    )
    return enforcer.permit_digest, decisions, projected_rules, enforcer


def _parse_allow_rules(allow: tuple[str, ...]) -> list:
    """Turn allow strings into naZelo NetworkRule objects (the eBPF allow-list)."""
    if not allow:
        return []
    from nazelo.network_rules import NetworkRule
    from nazelo.network_rules import get_preset as _get_net_preset

    rules: list = []
    for rule_str in allow:
        if rule_str.startswith("preset:"):
            name = rule_str.split(":", 1)[1]
            try:
                rules.extend(_get_net_preset(name))
            except KeyError as exc:
                raise TrustError(f"unknown egress preset {name!r}") from exc
        elif rule_str.startswith("port:"):
            rules.append(NetworkRule.allow_port(int(rule_str.split(":", 1)[1])))
        elif "/" in rule_str and any(c.isdigit() for c in rule_str):
            rules.append(NetworkRule.allow_cidr(rule_str))
        else:
            rules.append(NetworkRule.allow_domain(rule_str))
    return rules


def _sealed_ok(recorder: LitatoliEvidenceRecorder, run_id: str, log: Path) -> bool:
    """Prove the chain was actually written, not just attempted.

    Seals one closing marker through the recorder and reports whether it
    reached the chain — not whether the recorder tolerated losing it, which
    is what ``verified`` says without ``fail_closed``.
    """
    outcome = recorder.record_sandbox_event(
        "nazelo.run.sealed", {"run_id": run_id, "evidence_log": str(log)}
    )
    return entry_persisted(outcome)


def _receipt_problem(witness, receipt: dict, commit_head: str,
                     pinned_key: Optional[str]) -> Optional[str]:
    """Why *receipt* cannot be claimed as this run's anchor, or ``None``.

    It is verified the way a relying party verifies it — the same code — against
    *pinned_key* when the operator gave one, else against the key the witness
    itself presents. A witness that presents none (SCITT) needs the pin."""
    from .intoto import _verify_embedded_receipt

    if not isinstance(receipt, dict):
        return "the witness returned no receipt"
    kind = receipt.get("kind")
    key = pinned_key
    if key is None:
        try:
            if kind == "transparency-log" and hasattr(witness, "presented_key"):
                key = witness.presented_key()
            elif kind == "internal-ledger":
                key = receipt.get("ledger_public_key_pem") or None
            elif kind is None and receipt.get("witness_pubkey"):
                key = receipt["witness_pubkey"]
        except Exception as exc:  # noqa: BLE001 — no key is a failed check
            return (f"the witness {witness.witness_id} did not present a key to check "
                    f"its receipt against ({type(exc).__name__}: {exc}); pass "
                    "--witness-trusted-key")
        if key is None and kind != "rfc3161-tsa":
            # A TSA embeds its certificate and is checked against it; any
            # other witness with no key to check is not claimed.
            return (f"no key to check the {kind or 'witness'} receipt against; pass "
                    "--witness-trusted-key")
    if not _verify_embedded_receipt(receipt, expected_head=commit_head, trusted_key=key):
        return (f"the receipt from {witness.witness_id} does not verify "
                f"{'against the pinned key' if pinned_key else 'against the key it presents'}"
                " for this run")
    return None


def _read_entries(evidence_log: Path) -> list:
    """Every entry of the chain as parsed JSON; a line that is not JSON is kept
    as ``None`` so positions stay those of the file."""
    out = []
    try:
        with open(evidence_log, encoding="utf-8") as fh:
            for line in fh:
                if not line.strip():
                    continue
                try:
                    entry = json.loads(line)
                    out.append(entry if isinstance(entry, dict) else None)
                except ValueError:
                    out.append(None)
    except OSError:
        pass
    return out


def entry_at(entries: list, seq) -> Optional[dict]:
    """The entry at *seq*, read by position: in a chain litatoli verified,
    seq ``n`` is line ``n``. A second line claiming the same seq — a copy
    appended after the fact — is never the one returned."""
    if not isinstance(seq, int) or seq < 1 or seq > len(entries):
        return None
    entry = entries[seq - 1]
    return entry if isinstance(entry, dict) and entry.get("seq") == seq else None


def _entry_run_id(entry) -> Optional[str]:
    if not isinstance(entry, dict):
        return None
    payload = entry.get("payload")
    return payload.get("run_id") if isinstance(payload, dict) else None


def _run_anchor(evidence_log: Path, chain_start: int, run_ids) -> Optional[dict]:
    """Where this run begins in the chain, read just before its command starts.

    ``first``: the run's first entry (``seq``, signature) — a PimaTika decision,
    or the start marker when there is no permit. ``started``: the start marker,
    the last record sealed before the command ran. ``None`` when either cannot
    be found, which leaves the run unsealed: there is then nothing to show the
    pre-exec records survived."""
    entries = _read_entries(evidence_log)
    ours = [e for e in entries[chain_start:] if _entry_run_id(e) in run_ids]
    started = [e for e in ours
               if (e.get("payload") or {}).get("command") == "[nazelo] nazelo.run.started"]
    if not ours or not started:
        return None

    def _pos(e):
        return {"seq": e.get("seq"), "entry": e.get("blake3_signature")}
    return {"first": _pos(ours[0]), "started": _pos(started[-1])}


@dataclass(frozen=True)
class _ChainCheck:
    """What :func:`_verify_run_chain` found. ``ok`` only when every check held."""

    ok: bool = False
    problem: Optional[str] = None
    head: Optional[str] = None
    span: Optional[dict] = None
    verified_seqs: frozenset = frozenset()
    first_seq: Optional[int] = None


def _producer_pubkey(binary: str) -> Optional[str]:
    """The Ed25519 key litatoli signs with here — the one the chain must carry."""
    try:
        proc = subprocess.run([binary, "export-pubkey"], capture_output=True,
                              text=True, timeout=30)
    except (OSError, subprocess.SubprocessError):
        return None
    key = (proc.stdout or "").strip().split()[0] if proc.stdout.strip() else ""
    if proc.returncode != 0 or len(key) != 64:
        return None
    return key


def verify_chain_report(binary: str, evidence_log: Path, pubkey: str) -> dict:
    """``litatoli verify-chain`` pinned to *pubkey*, as its JSON report.

    Raises :class:`TrustError` when it cannot run or answers nothing readable."""
    try:
        proc = subprocess.run(
            [binary, "verify-chain", "--log-file", str(evidence_log),
             "--expected-pubkey", pubkey],
            capture_output=True, text=True, timeout=120)
        report = json.loads(proc.stdout or "{}")
    except (OSError, subprocess.SubprocessError, ValueError) as exc:
        raise TrustError(f"litatoli verify-chain could not run: {exc}") from exc
    if not isinstance(report, dict):
        raise TrustError("litatoli verify-chain answered something that is not a report")
    return report


def _verified_seqs(report: dict) -> frozenset:
    """The seqs litatoli reports as verified (``verify-chain:<seq>`` specs)."""
    seqs = set()
    for spec in report.get("specs") or ():
        sid = str(spec.get("id", ""))
        if spec.get("ok") is True and sid.startswith("verify-chain:"):
            try:
                seqs.add(int(sid.split(":", 1)[1]))
            except ValueError:
                continue
    return frozenset(seqs)


def _verify_run_chain(evidence_log: Path, anchor: Optional[dict], run_ids,
                      binary: Optional[str]) -> _ChainCheck:
    """Verify the chain this run sealed into, and locate the run in it.

    Holds only when litatoli verifies the WHOLE chain against this host's own
    signer, the run's first entry and its pre-exec anchor are still at the seq
    they had before the command started, with the same signature, and the run
    closes after them. A chain the command emptied and restarted verifies on
    its own — every line in it is signed — and fails here, because the records
    written before the command are gone from where they were."""
    if anchor is None:
        return _ChainCheck(problem=(
            "the records sealed before the command started could not be found in "
            "the chain, so nothing shows they survived the run"))
    bin_path = _resolve_litatoli_binary(binary)
    if not bin_path:
        return _ChainCheck(problem="no litatoli binary to verify the chain")
    pubkey = _producer_pubkey(bin_path)
    if not pubkey:
        return _ChainCheck(problem=(
            "litatoli has no Ed25519 key here (litatoli export-pubkey failed), so the "
            "chain's signer cannot be pinned; run `litatoli keygen`"))
    try:
        report = verify_chain_report(bin_path, evidence_log, pubkey)
    except TrustError as exc:
        return _ChainCheck(problem=str(exc))
    if report.get("overall_ok") is not True:
        bad = [s.get("id") for s in report.get("specs") or () if s.get("ok") is not True]
        return _ChainCheck(problem=(
            "litatoli does not verify the chain against this host's signer"
            + (f" ({', '.join(map(str, bad[:5]))})" if bad else "")))
    verified = _verified_seqs(report)
    entries = _read_entries(evidence_log)
    for name in ("first", "started"):
        pos = anchor[name]
        held = entry_at(entries, pos["seq"])
        if (pos["seq"] not in verified or held is None
                or held.get("blake3_signature") != pos["entry"]):
            return _ChainCheck(problem=(
                f"the chain no longer holds the run's {name} record at seq "
                f"{pos['seq']}: it was cut or restarted while the command ran"))
    ours = [e for i, e in enumerate(entries)
            if isinstance(e, dict) and _entry_run_id(e) in run_ids
            and e.get("seq") == i + 1 and e["seq"] >= anchor["first"]["seq"]
            and e["seq"] in verified]
    last = ours[-1] if ours else None
    if last is None or last["seq"] <= anchor["started"]["seq"] or \
            (last.get("payload") or {}).get("command") != "[nazelo] nazelo.run.sealed":
        return _ChainCheck(problem="the run's closing record is not the last of its records")
    span = {"first_seq": anchor["first"]["seq"], "first_entry": anchor["first"]["entry"],
            "last_seq": last["seq"]}
    return _ChainCheck(ok=True, head=last.get("blake3_signature"), span=span,
                       verified_seqs=verified, first_seq=anchor["first"]["seq"])
