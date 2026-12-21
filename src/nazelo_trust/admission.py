"""The admission gate: refuse to START a run whose (artifact, policy, posture,
backend) is not a pre-approved certification.

This is NOT PimaTika. PimaTika/permit decides, per egress action DURING a run, what
the workload may send. The admission gate decides, ONCE and BEFORE execution,
whether THIS artifact may run AT ALL under THIS permit / posture / backend — by
matching an approved-certification store. It sits ABOVE PimaTika: PimaTika
enforces whatever permit it is handed; admission ensures that permit (by its signed
digest) is the one approved for this artifact and backend, closing the
"test under policy A, deploy under policy B" continuity hole PimaTika cannot see.

Fail-closed throughout: a store that cannot be read in full must not admit, and
a run whose tuple matches nothing is refused before anything executes.
"""

from __future__ import annotations

import json
from pathlib import Path
from typing import Tuple

from .evidence import (
    Assertion,
    CertificationSubject,
    EnforcementStatus,
    ObservationMode,
    SourceIdentity,
    Subject,
    validate,
)


def load_approved_certs(path: Path) -> Tuple[CertificationSubject, ...]:
    """Load the approved-certification store (JSONL, one object per line). A
    malformed line is an error, never a silently-dropped approval (fail-closed)."""
    certs = []
    text = Path(path).read_text()
    for i, line in enumerate(text.splitlines(), 1):
        line = line.strip()
        if not line:
            continue
        try:
            d = json.loads(line)
            certs.append(CertificationSubject(
                artifact_digest=d["artifact_digest"],
                policy_digest=d["policy_digest"],
                posture_profile=d["posture_profile"],
                backend=d["backend"],
            ))
        except (json.JSONDecodeError, KeyError, TypeError) as exc:
            raise ValueError(f"approved-certs line {i} is malformed: {exc}") from exc
    return tuple(certs)


def admission_assertion(
    *,
    run_id: str,
    candidate: CertificationSubject,
    admitted: bool,
) -> Assertion:
    """Seal the admission verdict as an Enforced ``admission.decision`` — the
    build/test -> approval -> execution link, on the record."""
    return validate(Assertion(
        assertion_type="admission.decision",
        version=1,
        subject=Subject(run_id=run_id, artifact_digest=candidate.artifact_digest),
        source_identity=SourceIdentity(component="nazelo"),
        observation_mode=ObservationMode.ENFORCED,
        completeness_scope=(
            f"admission of (artifact={candidate.artifact_digest}, "
            f"policy={candidate.policy_digest}, posture={candidate.posture_profile}, "
            f"backend={candidate.backend}) against the approved-certification store "
            f"-> {'ADMITTED' if admitted else 'REFUSED'}"
        ),
        enforcement_status=EnforcementStatus.ENFORCED,
    ))
