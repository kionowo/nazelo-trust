"""Canonical evidence model + validator — the executable naZelo Trust contract.

Single source of truth for the four non-fungible assurance classes and the
fail-closed rules in ``docs/EVIDENCE-CONTRACT.md``. A producer assembles an
:class:`Assertion` and calls :func:`validate`; a missing field, an unknown
completeness scope, or a class claimed higher than the one derived from the
facts is a **refusal** (:class:`ContractViolation`) — never a weaker fact
emitted under a stronger name.

The assurance class is **derived and checked here**, never asserted by the
producer. This module is what stops observe-only from masquerading as Trust.
"""

from __future__ import annotations

from dataclasses import dataclass, field, replace
from enum import Enum
from typing import Iterable, Optional

# An Imported record proves NO absence: its completeness scope is always this.
NO_COMPLETENESS = "none"

# observation_status — did the enforcer's own evidence actually reach us?
# An Enforced assertion whose evidence could not be read is still enforced (the
# drop happened), but it is no longer a COMPLETE observation, so it must never
# reach the strongest (Attested) class. Absence means complete.
OBSERVATION_COMPLETE = "complete"
OBSERVATION_UNAVAILABLE = "unavailable"
_OBSERVATION_STATUSES = frozenset({OBSERVATION_COMPLETE, OBSERVATION_UNAVAILABLE})


class AssuranceClass(str, Enum):
    """The four non-fungible classes. A lower class never becomes a higher one."""

    IMPORTED = "imported"
    OBSERVED = "observed"
    ENFORCED = "enforced"
    ATTESTED = "attested"

    @property
    def rank(self) -> int:
        return {"imported": 0, "observed": 1, "enforced": 2, "attested": 3}[self.value]


class ObservationMode(str, Enum):
    """How the fact was captured — NOT the assurance class.

    ``attested`` is deliberately absent: it is not a capture mode but an
    :class:`AssuranceClass` reached only by adding a scoped posture attestation
    and an external witness on top of an ``enforced`` observation.
    """

    IMPORTED = "imported"  # the system reported it about itself
    OBSERVED = "observed"  # a controlled boundary the workload does not control saw it
    ENFORCED = "enforced"  # the component that blocks/authorizes saw it


class EnforcementStatus(str, Enum):
    ENFORCED = "enforced"
    OBSERVED_ONLY = "observed-only"
    NOT_APPLICABLE = "not-applicable"


@dataclass(frozen=True)
class WitnessStatus:
    kind: str  # "none" | "local-pin" | "local-witness" | "external"
    witness_id: Optional[str] = None

    @classmethod
    def none(cls) -> "WitnessStatus":
        return cls("none")

    @classmethod
    def local_pin(cls) -> "WitnessStatus":
        return cls("local-pin")

    @classmethod
    def external(cls, witness_id: str) -> "WitnessStatus":
        return cls("external", witness_id)

    @classmethod
    def local_witness(cls, witness_id: str) -> "WitnessStatus":
        """A witness whose key is held where the run is — a FileWitness. It
        co-signed the head, and its signature is real; it is not independent
        of the producer, so it never counts as external."""
        return cls("local-witness", witness_id)

    @classmethod
    def parse(cls, s: str) -> "WitnessStatus":
        s = (s or "none").strip()
        if s.startswith("external:") and len(s) > len("external:"):
            return cls.external(s.split(":", 1)[1])
        if s.startswith("local-witness:") and len(s) > len("local-witness:"):
            return cls.local_witness(s.split(":", 1)[1])
        if s == "local-pin":
            return cls.local_pin()
        return cls.none()

    def is_external(self) -> bool:
        return self.kind == "external" and bool(self.witness_id)

    def __str__(self) -> str:
        if self.is_external():
            return f"external:{self.witness_id}"
        if self.kind == "local-witness" and self.witness_id:
            return f"local-witness:{self.witness_id}"
        return self.kind


@dataclass(frozen=True)
class Subject:
    run_id: str
    tenant: Optional[str] = None
    app: Optional[str] = None
    artifact_digest: Optional[str] = None


@dataclass(frozen=True)
class SourceIdentity:
    component: str  # "pimatika" | "nazelo" | "litatoli" | ...
    key_id: Optional[str] = None


class ContractViolation(Exception):
    """Raised when an assertion cannot be emitted under the Evidence Contract."""


@dataclass(frozen=True)
class Assertion:
    assertion_type: str  # e.g. "egress.blocked"
    version: int
    subject: Subject
    source_identity: SourceIdentity
    observation_mode: ObservationMode
    completeness_scope: str
    enforcement_status: EnforcementStatus
    witness_status: WitnessStatus = field(default_factory=WitnessStatus.none)
    policy_digest: Optional[str] = None
    artifact_digest: Optional[str] = None
    # Whether the enforcer's own evidence was readable. None == complete;
    # "unavailable" caps the assertion below Attested (see derive_assurance_class).
    observation_status: Optional[str] = None
    # Digest of an external artefact this assertion seals (e.g. the ACTUAL runtime
    # config a posture.runtime_config assertion pins). "blake3:<hex>".
    config_digest: Optional[str] = None
    # Validated, never self-declared. None until validate() sets it.
    assurance_class: Optional[AssuranceClass] = None


def _require(cond: object, msg: str) -> None:
    if not cond:
        raise ContractViolation(msg)


def derive_assurance_class(a: Assertion, *, posture_present: bool) -> AssuranceClass:
    """Compute the assurance class from the facts. The producer never asserts it.

    - ``imported`` capture  -> IMPORTED
    - ``observed`` capture   -> OBSERVED
    - ``enforced`` capture   -> ENFORCED, upgraded to ATTESTED iff a scoped
      posture attestation is present for the run AND the head is anchored by an
      external witness.
    """
    if a.observation_mode is ObservationMode.IMPORTED:
        return AssuranceClass.IMPORTED
    if a.observation_mode is ObservationMode.OBSERVED:
        return AssuranceClass.OBSERVED
    # ENFORCED capture mode.
    _require(
        a.enforcement_status is EnforcementStatus.ENFORCED,
        "observation_mode=enforced requires enforcement_status=enforced",
    )
    # Transversal rule: if the enforcer acted but its evidence was unreadable,
    # the observation is incomplete — enforcement may hold, but we cannot prove
    # it completely, so the run must not reach the strongest profile.
    if a.observation_status == OBSERVATION_UNAVAILABLE:
        return AssuranceClass.ENFORCED
    if posture_present and a.witness_status.is_external():
        return AssuranceClass.ATTESTED
    return AssuranceClass.ENFORCED


def validate(
    a: Assertion,
    *,
    posture_present: bool = False,
    claimed_class: Optional[AssuranceClass] = None,
) -> Assertion:
    """The gatekeeper. Return a validated Assertion or raise ContractViolation.

    Fail-closed: a missing/empty required field, an ``unknown`` completeness
    scope, or a ``claimed_class`` higher than the derived one is a REFUSAL, not
    a silent downgrade. ``Imported`` assertions have their completeness scope
    forced to ``none`` (they never carry absence).
    """
    _require(a.assertion_type and a.version >= 1, "assertion_type and version>=1 are required")
    _require(a.subject and a.subject.run_id, "subject.run_id is required")
    _require(
        a.source_identity and a.source_identity.component,
        "source_identity.component is required",
    )
    _require(isinstance(a.observation_mode, ObservationMode), "observation_mode is required")
    _require(isinstance(a.enforcement_status, EnforcementStatus), "enforcement_status is required")

    # completeness_scope: mandatory, explicit, never "unknown".
    scope = (a.completeness_scope or "").strip()
    _require(scope, "completeness_scope is mandatory and must be explicit")
    _require(
        scope.lower() != "unknown",
        "completeness_scope 'unknown' is refused (fail-closed) — state it or do not emit",
    )

    # observation_status, when set, must be a known value — an unrecognised
    # string must never silently behave like "complete".
    _require(
        a.observation_status is None or a.observation_status in _OBSERVATION_STATUSES,
        f"observation_status must be one of {sorted(_OBSERVATION_STATUSES)} or None",
    )

    # Imported never carries absence — force the scope to `none`.
    if a.observation_mode is ObservationMode.IMPORTED:
        a = replace(a, completeness_scope=NO_COMPLETENESS)

    derived = derive_assurance_class(a, posture_present=posture_present)

    # A producer may claim a class, but never one higher than the facts support.
    if claimed_class is not None and claimed_class.rank > derived.rank:
        raise ContractViolation(
            f"claimed assurance '{claimed_class.value}' exceeds derived "
            f"'{derived.value}' — refused (classes are non-fungible)"
        )

    return replace(a, assurance_class=derived)


# --- Section 4: certification -> deployment admission (fail-closed) ----------


@dataclass(frozen=True)
class CertificationSubject:
    """The tuple a Ghost/twin certification is bound to. Binding the binary
    digest alone is insufficient: test-under-policy-A / deploy-under-policy-B
    must be refused."""

    artifact_digest: str
    policy_digest: str
    posture_profile: str
    backend: str


def admits(
    candidate: CertificationSubject,
    certifications: Iterable[CertificationSubject],
    *,
    backend_matters: bool = True,
) -> bool:
    """Production admission. Run ONLY if a certification matches artifact AND
    policy (permit) AND posture profile AND (when the guarantee depends on it)
    backend. Default-deny: no matching certification -> no run.
    """
    for c in certifications:
        if (
            c.artifact_digest == candidate.artifact_digest
            and c.policy_digest == candidate.policy_digest
            and c.posture_profile == candidate.posture_profile
            and (not backend_matters or c.backend == candidate.backend)
        ):
            return True
    return False
