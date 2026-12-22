"""The runtime-enforcement in-toto projection + third-party contract verifier.

The verifier re-derives each assertion's class from the statement alone (no
runtime), so it must ACCEPT an honest attestation and REFUSE any over-claim.
"""

from __future__ import annotations

import tempfile
from pathlib import Path

import pytest

from nazelo_trust.evidence import (
    Assertion,
    CertificationSubject,
    ContractViolation,
    EnforcementStatus,
    ObservationMode,
    SourceIdentity,
    Subject,
    WitnessStatus,
    validate,
)
from nazelo_trust.intoto import (
    PREDICATE_RUNTIME_ENFORCEMENT,
    STATEMENT_TYPE,
    runtime_enforcement_statement,
    statement_binding,
    verify_runtime_enforcement,
)
from nazelo_trust.witness import FileWitness, HeadRecord
from proofs import passed_suite, proof_assertions
from attested_runs import attested_run
from witnesses import RemoteWitness

CERT = CertificationSubject(
    artifact_digest="blake3:aaa",
    policy_digest="blake3:pol",
    posture_profile="microvm-strict",
    backend="microvm",
)

_KEY_CTR = [0]


def tmp_witness_key() -> Path:
    """A fresh, unique path for a FileWitness key (each test gets its own)."""
    _KEY_CTR[0] += 1
    return Path(tempfile.mkdtemp()) / f"witness-{_KEY_CTR[0]}.key"


def _conditions(artifact, policy="blake3:pol", posture="mv", backend="microvm"):
    """The run conditions a witness commits to (matches what the run builds)."""
    return {"artifact_digest": artifact, "policy_digest": policy,
            "posture_profile": posture, "backend": backend}


def _attest(wit, *, assertions, cert, chain_head="blake3:head", conditions=None,
            ceiling="attested", workload_status="verified", proof=True):
    """Build a statement, have the witness cosign a digest of the WHOLE statement
    (receipt stripped), then embed the receipt — exactly what the run does.
    *proof* adds what an attested run carries: the passed adversarial suite,
    its assertion and an enforcement observation."""
    if proof:
        assertions = list(assertions) + proof_assertions("run-1", cert.artifact_digest)
    st = runtime_enforcement_statement(
        run_id="run-1", assertions=assertions, assurance_ceiling=ceiling,
        witness_status=f"external:{wit.witness_id}", certification=cert,
        chain_head=chain_head, witness_receipt=None,
        run_conditions=conditions or _conditions(cert.artifact_digest),
        workload_status=workload_status,
        adversarial=passed_suite("run-1") if proof else None)
    receipt = wit.cosign(HeadRecord(log_id="log", sequence=0,
                                    head=statement_binding(st), run_id="run-1"))
    st["predicate"]["witness_receipt"] = receipt.as_dict()
    return st


def _egress_enforced():
    return validate(
        Assertion(
            assertion_type="egress.blocked",
            version=1,
            subject=Subject(run_id="run-1", artifact_digest="blake3:aaa"),
            source_identity=SourceIdentity(component="nazelo", key_id="k1"),
            observation_mode=ObservationMode.ENFORCED,
            completeness_scope="all packets on veth0 during run",
            enforcement_status=EnforcementStatus.ENFORCED,
        )
    )


# --- emitter -----------------------------------------------------------------


def test_statement_shape_and_binding():
    st = runtime_enforcement_statement(
        run_id="run-1",
        assertions=[_egress_enforced()],
        assurance_ceiling="enforced",
        witness_status="local-pin",
        certification=CERT,
    )
    assert st["_type"] == STATEMENT_TYPE
    assert st["predicateType"] == PREDICATE_RUNTIME_ENFORCEMENT
    names = {s["name"] for s in st["subject"]}
    assert {"artifact", "policy"} <= names
    assert st["subject"][0]["digest"]["blake3"] == "aaa"
    assert st["predicate"]["binding"]["policy_digest"] == "blake3:pol"


def test_emitter_refuses_without_an_artifact_to_bind_to():
    a = validate(
        Assertion(
            assertion_type="workload.output",
            version=1,
            subject=Subject(run_id="run-1"),  # no artifact digest anywhere
            source_identity=SourceIdentity(component="workload"),
            observation_mode=ObservationMode.IMPORTED,
            completeness_scope="none",
            enforcement_status=EnforcementStatus.NOT_APPLICABLE,
        )
    )
    with pytest.raises(ContractViolation):
        runtime_enforcement_statement(
            run_id="run-1", assertions=[a], assurance_ceiling=None, witness_status="none"
        )


# --- verifier: accepts honest, refuses over-claims ---------------------------


def test_verifier_accepts_an_honest_enforced_statement():
    st = runtime_enforcement_statement(
        run_id="run-1",
        assertions=[_egress_enforced()],
        assurance_ceiling="enforced",
        witness_status="local-pin",
        certification=CERT,
    )
    r = verify_runtime_enforcement(st)
    assert r.ok, r.problems
    assert r.ceiling == "enforced"


def test_verifier_rejects_an_assertion_over_claim():
    st = runtime_enforcement_statement(
        run_id="run-1",
        assertions=[_egress_enforced()],
        assurance_ceiling="enforced",
        witness_status="local-pin",
        certification=CERT,
    )
    # Tamper: claim 'attested' on an assertion whose facts derive only 'enforced'.
    st["predicate"]["assertions"][0]["assurance_class"] = "attested"
    r = verify_runtime_enforcement(st)
    assert not r.ok
    assert any("over-claim" in p for p in r.problems)


def test_verifier_rejects_attested_ceiling_without_external_witness():
    st = runtime_enforcement_statement(
        run_id="run-1",
        assertions=[_egress_enforced()],
        assurance_ceiling="enforced",
        witness_status="local-pin",
        certification=CERT,
    )
    st["predicate"]["assurance_ceiling"] = "attested"  # but witness is local-pin
    r = verify_runtime_enforcement(st)
    assert not r.ok
    assert any("attested" in p and "witness" in p for p in r.problems)


def test_verifier_rejects_ceiling_above_strongest_assertion():
    imported = validate(
        Assertion(
            assertion_type="workload.output",
            version=1,
            subject=Subject(run_id="run-1", artifact_digest="blake3:aaa"),
            source_identity=SourceIdentity(component="workload"),
            observation_mode=ObservationMode.IMPORTED,
            completeness_scope="none",
            enforcement_status=EnforcementStatus.NOT_APPLICABLE,
        )
    )
    st = runtime_enforcement_statement(
        run_id="run-1",
        assertions=[imported],
        assurance_ceiling="enforced",  # but the only assertion is imported
        witness_status="none",
        certification=CERT,
    )
    r = verify_runtime_enforcement(st)
    assert not r.ok
    assert any("exceeds" in p for p in r.problems)


def test_verifier_requires_binding_by_default():
    st = runtime_enforcement_statement(
        run_id="run-1",
        assertions=[_egress_enforced()],
        assurance_ceiling="enforced",
        witness_status="local-pin",
        certification=None,  # no binding
    )
    assert not verify_runtime_enforcement(st).ok
    assert verify_runtime_enforcement(st, require_binding=False).ok


def _posture(artifact="blake3:aaa", scope="workload capability set at exec"):
    return validate(Assertion(
        assertion_type="posture.isolation", version=1,
        subject=Subject(run_id="run-1", artifact_digest=artifact),
        source_identity=SourceIdentity(component="nazelo"),
        observation_mode=ObservationMode.ENFORCED, completeness_scope=scope,
        enforcement_status=EnforcementStatus.ENFORCED,
        witness_status=WitnessStatus.external("adzelmo-1")), posture_present=True)


def test_attested_round_trip_with_external_witness_and_posture():
    # An attested claim PROVES itself: the witness commits to a digest of the
    # WHOLE statement, and the verifier re-checks the receipt against a key IT pins.
    wit = RemoteWitness(witness_id="adzelmo-1")
    st = _attest(wit, assertions=[_posture()], cert=CERT)
    # Without the pinned key, the strongest claim cannot be confirmed.
    assert not verify_runtime_enforcement(st).ok
    # With the relying party's pinned key, it verifies.
    r = verify_runtime_enforcement(st, trusted_witness_key=wit.trusted_key)
    assert r.ok, r.problems
    assert r.ceiling == "attested"


def test_a_locally_signed_receipt_is_no_external_witness():
    """A FileWitness receipt verifies — its signature is real — and its key sits
    on the producer's host. It is not an external witness, and cannot carry the
    ceiling to attested, even with that key pinned."""
    local = FileWitness(tmp_witness_key(), witness_id="on-this-host")
    st = _attest(local, assertions=[_posture()], cert=CERT)
    r = verify_runtime_enforcement(st, trusted_witness_key=local.public_key_hex)
    assert not r.ok
    assert any("local witness receipt" in p for p in r.problems), r.problems


def test_a_genuine_remote_receipt_carries_the_ceiling():
    remote = RemoteWitness(witness_id="customer-registry")
    st = _attest(remote, assertions=[_posture()], cert=CERT)
    assert st["predicate"]["witness_receipt"]["kind"] == "internal-ledger"
    r = verify_runtime_enforcement(st, trusted_witness_key=remote.trusted_key)
    assert r.ok, r.problems
    assert r.ceiling == "attested"


def test_attested_without_a_verified_workload_is_refused():
    # Everything else holds — posture, external witness, a receipt that verifies
    # against the pinned key — but nobody checked which program ran.
    wit = RemoteWitness(witness_id="adzelmo-1")
    for status in ("not-checked", None):
        st = _attest(wit, assertions=[_posture()], cert=CERT, workload_status=status)
        r = verify_runtime_enforcement(st, trusted_witness_key=wit.trusted_key)
        assert not r.ok
        assert any("workload_status" in p for p in r.problems), r.problems


def test_an_enforced_statement_needs_no_workload_status():
    wit = RemoteWitness(witness_id="adzelmo-1")
    st = _attest(wit, assertions=[_posture()], cert=CERT, ceiling="enforced",
                 workload_status=None)
    assert "workload_status" not in st["predicate"]
    assert not any("workload_status" in p for p in
                   verify_runtime_enforcement(st, trusted_witness_key=wit.trusted_key).problems)


def test_attested_without_an_embedded_receipt_is_refused():
    # THE closed hole: attested with only a witness_status STRING and no receipt
    # is refused, even with a pinned key on hand.
    st = runtime_enforcement_statement(
        run_id="r", assertions=[_posture()], assurance_ceiling="attested",
        witness_status="external:x", certification=CERT, chain_head="blake3:h")
    r = verify_runtime_enforcement(st, trusted_witness_key="deadbeef")
    assert not r.ok
    assert any("no proof" in p or "receipt" in p for p in r.problems)


def test_attested_with_a_receipt_from_a_foreign_key_is_refused():
    wit = RemoteWitness(witness_id="adzelmo-1")
    st = _attest(wit, assertions=[_posture()], cert=CERT)
    other = RemoteWitness(witness_id="y")
    r = verify_runtime_enforcement(st, trusted_witness_key=other.trusted_key)
    assert not r.ok
    assert any("does not verify" in p for p in r.problems)


def test_a_receipt_cannot_be_reused_under_any_altered_claim():
    # Proven-by-exploit regression, generalised: run A's real receipt must not
    # validate a statement with ANY field changed — a different artifact, a
    # different policy, or even embellished assertion prose. The witness committed
    # to a digest of the whole statement, so any edit breaks the binding.
    wit = RemoteWitness(witness_id="adzelmo-1")
    art_a = "blake3:" + "a1" * 32
    art_b = "blake3:" + "b2" * 32
    cert_a = CertificationSubject(artifact_digest=art_a, policy_digest="blake3:lax",
                                  posture_profile="mv", backend="microvm")
    st_a = _attest(wit, assertions=[_posture(art_a)], cert=cert_a,
                   conditions=_conditions(art_a, policy="blake3:lax"))
    assert verify_runtime_enforcement(st_a, trusted_witness_key=wit.trusted_key).ok
    receipt = st_a["predicate"]["witness_receipt"]
    key = wit.trusted_key

    import copy

    def reuse_with(mutate):
        st = copy.deepcopy(st_a)
        mutate(st)
        st["predicate"]["witness_receipt"] = receipt  # run A's real receipt
        return verify_runtime_enforcement(st, trusted_witness_key=key)

    # A different artifact (subject + run_conditions).
    def swap_artifact(st):
        st["subject"] = [s if s.get("name") != "artifact"
                         else {"name": "artifact", "digest": {"blake3": "b2" * 32}}
                         for s in st["subject"]]
        st["predicate"]["run_conditions"]["artifact_digest"] = art_b
    assert not reuse_with(swap_artifact).ok

    # A different (stricter) policy.
    def swap_policy(st):
        st["predicate"]["run_conditions"]["policy_digest"] = "blake3:STRICT"
    assert not reuse_with(swap_policy).ok

    # Embellished assertion prose — even this now breaks the binding.
    def embellish(st):
        st["predicate"]["assertions"][0]["completeness_scope"] = \
            "every packet on every interface fully inspected (embellished)"
    r = reuse_with(embellish)
    assert not r.ok
    assert any("does not verify" in p for p in r.problems)


def test_verifier_rejects_attested_when_an_observation_is_unavailable():
    # Transversal rule, re-applied by a third party: the producer may not claim
    # 'attested' if any assertion admits its enforcer evidence was unreadable —
    # even with a valid external witness. The proof defends itself.
    from nazelo_trust.evidence import OBSERVATION_UNAVAILABLE

    posture = validate(
        Assertion(
            assertion_type="posture.isolation", version=1,
            subject=Subject(run_id="run-1", artifact_digest="blake3:aaa"),
            source_identity=SourceIdentity(component="nazelo"),
            observation_mode=ObservationMode.ENFORCED,
            completeness_scope="workload capability set at exec",
            enforcement_status=EnforcementStatus.ENFORCED,
            witness_status=WitnessStatus.external("adzelmo-1"),
        ),
        posture_present=True,
    )
    egress_blind = validate(
        Assertion(
            assertion_type="egress.enforced", version=1,
            subject=Subject(run_id="run-1", artifact_digest="blake3:aaa"),
            source_identity=SourceIdentity(component="nazelo"),
            observation_mode=ObservationMode.ENFORCED,
            completeness_scope="egress on the sandbox interface during the run",
            enforcement_status=EnforcementStatus.ENFORCED,
            witness_status=WitnessStatus.external("adzelmo-1"),
            observation_status=OBSERVATION_UNAVAILABLE,
        ),
        posture_present=True,
    )
    st = runtime_enforcement_statement(
        run_id="run-1",
        assertions=[posture, egress_blind],
        assurance_ceiling="attested",
        witness_status="external:adzelmo-1",
        certification=CERT,
    )
    r = verify_runtime_enforcement(st)
    assert not r.ok
    assert any("unavailable" in p for p in r.problems)


# --- an assertion belongs to its run, and attested rests on a proof ----------


def test_an_assertion_from_another_run_is_refused():
    """A correctly derived assertion carried over from run B into run A's
    statement is B's claim, and counts for nothing here."""
    import copy

    wit = RemoteWitness(witness_id="w")
    st = _attest(wit, assertions=[_posture()], cert=CERT)
    forged = copy.deepcopy(st)
    forged["predicate"]["assertions"][0]["run_id"] = "run-B"
    r = verify_runtime_enforcement(forged, trusted_witness_key=wit.trusted_key)
    assert not r.ok
    assert any("names run 'run-B'" in p for p in r.problems), r.problems


def test_an_assertion_about_another_artifact_is_refused():
    wit = RemoteWitness(witness_id="w")
    st = _attest(wit, assertions=[_posture()], cert=CERT)
    st["predicate"]["assertions"][0]["artifact_digest"] = "blake3:" + "ee" * 32
    r = verify_runtime_enforcement(st, trusted_witness_key=wit.trusted_key)
    assert any("another artifact" in p for p in r.problems), r.problems


def test_attested_without_an_adversarial_result_is_refused():
    """Posture, witness and an enforcement observation, and no proof that the
    boundary held: the ceiling cannot be attested."""
    wit = RemoteWitness(witness_id="w")
    st = _attest(wit, assertions=[_posture()], cert=CERT, proof=False)
    r = verify_runtime_enforcement(st, trusted_witness_key=wit.trusted_key)
    assert not r.ok
    assert any("without an adversarial proof" in p for p in r.problems), r.problems
    assert any("posture.adversarial" in p for p in r.problems), r.problems
    assert any("enforcement observation" in p for p in r.problems), r.problems


@pytest.mark.parametrize("mutate,expected", [
    (lambda pr: pr["probes"][0].update(outcome="breach"), "not blocked"),
    (lambda pr: pr.update(passed=False), "did not pass"),
    (lambda pr: [p.update(boundary="syscall", decisive=False) for p in pr["probes"]],
     "no decisive probe"),
    (lambda pr: pr["probes"][0].update(decisive=False), "where its boundary is decisive"),
    (lambda pr: pr["probes"][0].update(started=False), "never started"),
    (lambda pr: pr["probes"][0].update(probe_run_id="run-1"), "its own, correlated run"),
], ids=["breach", "not-passed", "no-decisive", "decisive-flag-lies", "not-started",
        "same-run"])
def test_an_adversarial_proof_that_does_not_hold_is_refused(mutate, expected):
    wit = RemoteWitness(witness_id="w")
    st = _attest(wit, assertions=[_posture()], cert=CERT)
    mutate(st["predicate"]["adversarial"])
    r = verify_runtime_enforcement(st, trusted_witness_key=wit.trusted_key)
    assert not r.ok
    assert any(expected in p for p in r.problems), r.problems


@pytest.mark.parametrize("mutate", [
    lambda st: st.update(predicate="not-an-object"),
    lambda st: st.update(subject={"name": "artifact"}),
    lambda st: st["predicate"].update(assertions={"a": 1}),
    lambda st: st["predicate"]["assertions"].append("a string"),
    lambda st: st["predicate"]["assertions"][0].pop("observation_mode"),
    lambda st: st["predicate"]["assertions"][0].update(run_id=7),
    lambda st: st["predicate"].update(run_id=None),
    lambda st: st["predicate"].update(adversarial={"passed": "yes", "probes": []}),
    lambda st: st["subject"][0].update(digest="blake3:aaa"),
], ids=["predicate", "subject", "assertions-map", "assertion-string", "no-mode",
        "run-id-int", "no-run-id", "adversarial", "digest-string"])
def test_a_malformed_statement_is_refused_in_words(mutate):
    wit = RemoteWitness(witness_id="w")
    st = _attest(wit, assertions=[_posture()], cert=CERT)
    mutate(st)
    r = verify_runtime_enforcement(st, trusted_witness_key=wit.trusted_key)
    assert not r.ok
    assert all(p.startswith("malformed:") for p in r.problems), r.problems



def test_attested_without_a_posture_isolation_assertion_is_refused():
    """Proof, witness and enforcement, and no declared isolation for the
    adversarial suite to have attacked."""
    wit = RemoteWitness(witness_id="w")
    st = _attest(wit, assertions=[], cert=CERT)
    assert not any(a["assertion_type"] == "posture.isolation"
                   for a in st["predicate"]["assertions"])
    r = verify_runtime_enforcement(st, trusted_witness_key=wit.trusted_key)
    assert not r.ok
    assert any("posture.isolation" in p for p in r.problems), r.problems


# --- producer to verifier: the run that announces attested proves it ---------


def test_a_run_announcing_attested_writes_a_statement_that_verifies(tmp_path, monkeypatch):
    """The statement the run writes must verify as attested against the
    witness's key — and only that key."""
    result, statement, witness = attested_run(tmp_path, monkeypatch)
    assert result.assurance_ceiling == "attested", result.as_dict()
    assert result.witness_status == "external:customer-registry"

    classes = {a["assertion_type"]: a["assurance_class"]
               for a in statement["predicate"]["assertions"]}
    assert "attested" in classes.values(), classes
    verdict = verify_runtime_enforcement(statement, require_binding=False,
                                         trusted_witness_key=witness.trusted_key)
    assert verdict.ok, verdict.problems
    assert verdict.ceiling == "attested"
    # The receipt gate holds: another key, or none, does not confirm it.
    other = RemoteWitness(witness_id="someone-else")
    assert not verify_runtime_enforcement(statement, require_binding=False,
                                          trusted_witness_key=other.trusted_key).ok
    assert not verify_runtime_enforcement(statement, require_binding=False).ok


def test_a_probe_whose_record_was_not_sealed_cannot_carry_attested(tmp_path, monkeypatch):
    """One probe's record is refused by the chain, every other record and the
    final seal succeed: the suite fails, the run says why, and the statement
    — as written, or with its ceiling raised — never verifies as attested."""
    from types import SimpleNamespace

    from nazelo_trust.intoto import PROBE_EVENT

    refused = []

    def seal(event, details):
        if event == PROBE_EVENT and not refused:
            refused.append(details["probe_run_id"])
            # What the Litatoli recorder answers when its entry did not land.
            return SimpleNamespace(verified=False, error_message="the log refused the entry")
        return True

    result, statement, witness = attested_run(tmp_path, monkeypatch, seal=seal)
    assert result.sealed and result.posture_attested is False
    assert result.assurance_ceiling == "enforced", result.as_dict()
    probes = statement["predicate"]["adversarial"]["probes"]
    assert [p["probe_run_id"] for p in probes if p.get("sealed") is False] == refused
    assert statement["predicate"]["adversarial"]["passed"] is False

    verdict = verify_runtime_enforcement(statement, require_binding=False,
                                         trusted_witness_key=witness.trusted_key)
    assert verdict.ceiling != "attested"
    raised = _json_copy(statement)
    raised["predicate"]["assurance_ceiling"] = "attested"
    raised["predicate"]["adversarial"]["passed"] = True
    verdict = verify_runtime_enforcement(raised, require_binding=False,
                                         trusted_witness_key=witness.trusted_key)
    assert not verdict.ok
    assert any("could not be sealed" in p for p in verdict.problems), verdict.problems


def _json_copy(value):
    import json as _json
    return _json.loads(_json.dumps(value))
