"""What an attested statement carries besides its witness, for tests: a passed
adversarial suite, each probe under its own correlated run, the
``posture.adversarial`` assertion it yields, and an enforcement observation."""

from __future__ import annotations

from nazelo_trust.adversarial import probe_run_id
from nazelo_trust.evidence import (
    Assertion,
    EnforcementStatus,
    ObservationMode,
    SourceIdentity,
    Subject,
    validate,
)


def passed_suite(run_id: str) -> dict:
    """The statement's ``adversarial`` section for a suite that held."""
    return {"passed": True, "probes": [
        {"probe": name, "probe_run_id": probe_run_id(run_id, i, name),
         "boundary": boundary, "decisive": True, "outcome": "blocked"}
        for i, (name, boundary) in enumerate((("egress-escape", "egress"),
                                              ("vsock-host", "vsock")))]}


def proof_assertions(run_id: str, artifact: str) -> list:
    """``posture.adversarial`` and ``egress.enforced`` for *run_id*."""
    def made(kind, scope):
        return validate(Assertion(
            assertion_type=kind, version=1,
            subject=Subject(run_id=run_id, artifact_digest=artifact),
            source_identity=SourceIdentity(component="nazelo"),
            observation_mode=ObservationMode.ENFORCED, completeness_scope=scope,
            enforcement_status=EnforcementStatus.ENFORCED))
    return [made("posture.adversarial", "2/2 DECISIVE escape probes blocked"),
            made("egress.enforced", "egress held to the allow-list")]
