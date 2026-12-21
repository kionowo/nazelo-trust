"""The Evidence Contract, locked as tests.

Each test pins one fail-closed rule from docs/EVIDENCE-CONTRACT.md. If any of
these ever passes when it should refuse, observe-only can masquerade as Trust.
"""

from __future__ import annotations

import pytest

from nazelo_trust.evidence import (
    Assertion,
    AssuranceClass,
    CertificationSubject,
    ContractViolation,
    EnforcementStatus,
    NO_COMPLETENESS,
    OBSERVATION_UNAVAILABLE,
    ObservationMode,
    SourceIdentity,
    Subject,
    WitnessStatus,
    admits,
    validate,
)


def _assertion(**over):
    base = dict(
        assertion_type="egress.blocked",
        version=1,
        subject=Subject(run_id="run-1"),
        source_identity=SourceIdentity(component="nazelo", key_id="k1"),
        observation_mode=ObservationMode.ENFORCED,
        completeness_scope="all packets on veth0 during run",
        enforcement_status=EnforcementStatus.ENFORCED,
    )
    base.update(over)
    return Assertion(**base)


# --- class derivation (never self-declared) ---------------------------------


def test_enforced_without_posture_or_witness_is_enforced_not_attested():
    a = validate(_assertion())
    assert a.assurance_class is AssuranceClass.ENFORCED


def test_attested_requires_posture_and_external_witness():
    a = validate(
        _assertion(witness_status=WitnessStatus.external("adzelmo-1")),
        posture_present=True,
    )
    assert a.assurance_class is AssuranceClass.ATTESTED


def test_enforced_with_witness_but_no_posture_is_only_enforced():
    a = validate(
        _assertion(witness_status=WitnessStatus.external("adzelmo-1")),
        posture_present=False,
    )
    assert a.assurance_class is AssuranceClass.ENFORCED


def test_local_pin_never_reaches_attested():
    a = validate(
        _assertion(witness_status=WitnessStatus.local_pin()),
        posture_present=True,
    )
    assert a.assurance_class is AssuranceClass.ENFORCED


def test_observed_capture_is_observed():
    a = validate(_assertion(observation_mode=ObservationMode.OBSERVED,
                            enforcement_status=EnforcementStatus.OBSERVED_ONLY))
    assert a.assurance_class is AssuranceClass.OBSERVED


# --- transversal rule: unreadable evidence caps below Attested ---------------


def test_unavailable_observation_caps_below_attested_even_when_fully_witnessed():
    # The enforcer acted (enforcement_status still ENFORCED) but its own drop
    # evidence could not be read. Posture + an external witness are both present,
    # which would otherwise reach Attested — the incomplete observation must
    # still cap the class at Enforced, never the strongest profile.
    a = validate(
        _assertion(witness_status=WitnessStatus.external("adzelmo-1"),
                   observation_status=OBSERVATION_UNAVAILABLE),
        posture_present=True,
    )
    assert a.assurance_class is AssuranceClass.ENFORCED


def test_complete_observation_still_reaches_attested():
    # The control test: same inputs, observation available, reaches Attested.
    a = validate(
        _assertion(witness_status=WitnessStatus.external("adzelmo-1")),
        posture_present=True,
    )
    assert a.assurance_class is AssuranceClass.ATTESTED


def test_unknown_observation_status_is_refused():
    # An unrecognised status must never silently behave like "complete".
    with pytest.raises(ContractViolation):
        validate(_assertion(observation_status="maybe"))


# --- Imported never carries absence -----------------------------------------


def test_imported_forces_completeness_scope_to_none():
    a = validate(
        _assertion(
            observation_mode=ObservationMode.IMPORTED,
            enforcement_status=EnforcementStatus.NOT_APPLICABLE,
            completeness_scope="the whole otel trace",  # a lie about absence
        )
    )
    assert a.assurance_class is AssuranceClass.IMPORTED
    assert a.completeness_scope == NO_COMPLETENESS


# --- fail-closed on fields ---------------------------------------------------


def test_unknown_completeness_scope_is_refused():
    with pytest.raises(ContractViolation):
        validate(_assertion(completeness_scope="unknown"))


def test_empty_completeness_scope_is_refused():
    with pytest.raises(ContractViolation):
        validate(_assertion(completeness_scope="   "))


def test_missing_run_id_is_refused():
    with pytest.raises(ContractViolation):
        validate(_assertion(subject=Subject(run_id="")))


def test_missing_source_component_is_refused():
    with pytest.raises(ContractViolation):
        validate(_assertion(source_identity=SourceIdentity(component="")))


def test_enforced_mode_without_enforcement_status_is_refused():
    with pytest.raises(ContractViolation):
        validate(_assertion(enforcement_status=EnforcementStatus.OBSERVED_ONLY))


# --- non-fungibility ---------------------------------------------------------


def test_claiming_a_higher_class_than_derived_is_refused():
    with pytest.raises(ContractViolation):
        validate(_assertion(), claimed_class=AssuranceClass.ATTESTED)


def test_claiming_the_derived_class_is_fine():
    a = validate(_assertion(), claimed_class=AssuranceClass.ENFORCED)
    assert a.assurance_class is AssuranceClass.ENFORCED


def test_claiming_a_lower_class_is_allowed():
    # Under-claiming is honest; only over-claiming is refused.
    a = validate(_assertion(), claimed_class=AssuranceClass.OBSERVED)
    assert a.assurance_class is AssuranceClass.ENFORCED


# --- section 4: certification -> deployment admission ------------------------


def _cert(**over):
    base = dict(
        artifact_digest="blake3:aaa",
        policy_digest="blake3:pol",
        posture_profile="microvm-strict",
        backend="microvm",
    )
    base.update(over)
    return CertificationSubject(**base)


def test_admits_when_everything_matches():
    assert admits(_cert(), [_cert()]) is True


def test_refuses_when_policy_differs_test_A_deploy_B():
    candidate = _cert(policy_digest="blake3:pol-B")
    assert admits(candidate, [_cert(policy_digest="blake3:pol-A")]) is False


def test_refuses_when_only_the_binary_matches():
    # Same artifact, different posture profile -> not admitted.
    candidate = _cert(posture_profile="tl1-dev")
    assert admits(candidate, [_cert(posture_profile="microvm-strict")]) is False


def test_refuses_when_backend_differs_and_backend_matters():
    candidate = _cert(backend="tl1")
    assert admits(candidate, [_cert(backend="microvm")]) is False


def test_backend_may_be_waived_when_the_guarantee_does_not_depend_on_it():
    candidate = _cert(backend="tl1")
    assert admits(candidate, [_cert(backend="microvm")], backend_matters=False) is True


def test_no_certification_means_no_run():
    assert admits(_cert(), []) is False
