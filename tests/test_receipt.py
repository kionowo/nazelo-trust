"""Reading a run back from what naZelo Trust produced (``receipt``).

The fixture is a real run — `nazelo-trust run --preset dev --intoto --sign` —
kept as it came out: its chain and the DSSE envelope over its statement. What a
naZelo SaaS or an auditor reads from it must come from the chain, and every
claim the statement makes beyond its facts must be refused.
"""

from __future__ import annotations

import base64
import json
from pathlib import Path

import pytest

from nazelo_trust.receipt import (
    ReceiptRefused,
    run_facts,
    statement_of,
    verify_envelope,
)

_F = Path(__file__).parent / "fixtures" / "receipt"
_CHAIN = (_F / "chain.jsonl").read_text(encoding="utf-8")
_ENVELOPE = json.loads((_F / "stmt.dsse").read_text(encoding="utf-8"))
_PUB = (_F / "producer.pubkey").read_text(encoding="utf-8").strip()


def _statement():
    return statement_of(_ENVELOPE)


def test_the_envelope_is_the_producers_and_no_one_elses():
    assert verify_envelope(_ENVELOPE, _PUB)
    assert not verify_envelope(_ENVELOPE, "ab" * 32)


def test_an_envelope_whose_payload_was_swapped_does_not_verify():
    forged = dict(_ENVELOPE)
    statement = _statement()
    statement["predicate"]["assurance_ceiling"] = "attested"
    forged["payload"] = base64.b64encode(json.dumps(statement).encode()).decode()
    assert not verify_envelope(forged, _PUB)


def test_the_facts_come_from_the_chain():
    facts = run_facts(_statement(), _CHAIN)
    assert facts["run_id"] == "RUN-REAL-1"
    assert facts["trust_level"] == "TL1" and facts["backend"] == "sandbox_tl1"
    assert facts["exit_code"] == 0 and facts["outcome"] == "succeeded"
    assert facts["network_isolated"] is True
    assert facts["events"][:3] == ["sandbox.create", "sandbox.exec", "sandbox.destroy"]
    assert {a["assertion_type"] for a in facts["assertions"]} >= {"posture.isolation"}


def test_a_claim_above_its_facts_is_refused():
    statement = _statement()
    statement["predicate"]["assurance_ceiling"] = "attested"
    with pytest.raises(ReceiptRefused) as refused:
        run_facts(statement, _CHAIN)
    assert refused.value.reason == "over_claim"


def test_a_chain_cut_short_is_not_the_statements():
    cut = "".join(_CHAIN.splitlines(keepends=True)[:-1])
    with pytest.raises(ReceiptRefused) as refused:
        run_facts(_statement(), cut)
    assert refused.value.reason == "head_mismatch"


def test_a_statement_naming_another_backend_is_refused():
    statement = _statement()
    statement["predicate"]["run_conditions"]["backend"] = "sandbox_tl4"
    with pytest.raises(ReceiptRefused) as refused:
        run_facts(statement, _CHAIN)
    assert refused.value.reason == "statement_contradicts_chain"


def test_two_sandboxes_under_one_run_id_are_not_one_run():
    lines = _CHAIN.splitlines(keepends=True)
    create = next(ln for ln in lines if '\\"event\\": \\"sandbox.create\\"' in ln
                  or '"event": "sandbox.create"' in json.loads(ln)["payload"])
    doubled = "".join([create] + lines)
    with pytest.raises(ReceiptRefused) as refused:
        run_facts(_statement(), doubled)
    assert refused.value.reason == "statement_contradicts_chain"


def test_a_statement_for_another_run_carries_that_runs_assertions():
    # Its assertions still name RUN-REAL-1: they are another run's claims.
    statement = _statement()
    statement["predicate"]["run_id"] = "RUN-SOMEONE-ELSE"
    with pytest.raises(ReceiptRefused) as refused:
        run_facts(statement, _CHAIN)
    assert refused.value.reason == "assertion_foreign"


def test_a_statement_for_another_run_finds_no_sandbox():
    statement = _statement()
    statement["predicate"]["run_id"] = "RUN-SOMEONE-ELSE"
    for a in statement["predicate"]["assertions"]:
        a["run_id"] = "RUN-SOMEONE-ELSE"
    with pytest.raises(ReceiptRefused) as refused:
        run_facts(statement, _CHAIN)
    assert refused.value.reason == "statement_contradicts_chain"


def test_an_unreadable_envelope_is_refused():
    with pytest.raises(ReceiptRefused) as refused:
        statement_of({"payload": "%%%"})
    assert refused.value.reason == "statement_unreadable"


def test_reading_a_run_does_not_load_the_sandbox():
    # naZelo SaaS installs this package without its dependencies and imports
    # this one module: importing it must not reach nazelo or pimatika.
    import subprocess
    import sys

    code = ("import sys, nazelo_trust.receipt; "
            "bad = [m for m in sys.modules if m.split('.')[0] in ('nazelo', 'pimatika', "
            "'pimatika_nazelo', 'litatoli')]; print(bad)")
    out = subprocess.run([sys.executable, "-c", code], capture_output=True, text=True,
                         check=True)
    assert out.stdout.strip() == "[]", out.stdout


# --- one sandbox, one lifecycle, its backend's level -----------------------


def _rewrite(event: str, change) -> str:
    """The fixture chain with *event*'s details passed through *change*; the
    statement, its signature and the chain head are left as they are."""
    out = []
    for line in _CHAIN.splitlines(keepends=True):
        entry = json.loads(line)
        payload = entry.get("payload")
        try:
            outer = json.loads(payload) if isinstance(payload, str) else payload
            inner = json.loads(outer["stdout"])
        except (ValueError, KeyError, TypeError):
            out.append(line)
            continue
        if inner.get("event") != event:
            out.append(line)
            continue
        if change is None:
            continue                           # the event is dropped
        change(inner["details"])
        outer["stdout"] = json.dumps(inner)
        entry["payload"] = json.dumps(outer) if isinstance(payload, str) else outer
        out.append(json.dumps(entry) + "\n")
    return "".join(out)


def _refused(chain) -> str:
    with pytest.raises(ReceiptRefused) as refused:
        run_facts(_statement(), chain)
    return refused.value.reason


def test_a_tl4_creation_executed_by_a_tl1_backend_is_refused():
    # The statement is the producer's, correctly signed and matching the chain
    # head; only the chain's creation claims the microVM level.
    assert verify_envelope(_ENVELOPE, _PUB)
    chain = _rewrite("sandbox.create", lambda d: d.update(trust_level=4))
    assert _refused(chain) == "statement_contradicts_chain"


def test_a_run_with_no_destruction_is_not_a_whole_lifecycle():
    assert _refused(_rewrite("sandbox.destroy", None)) == "statement_contradicts_chain"


def test_a_lifecycle_spread_over_two_sandboxes_is_refused():
    chain = _rewrite("sandbox.exec", lambda d: d.update(sandbox_id="another-sandbox"))
    assert _refused(chain) == "statement_contradicts_chain"


def test_a_backend_whose_level_is_unknown_is_refused():
    statement = _statement()
    statement["predicate"]["run_conditions"]["backend"] = "sandbox_homemade"
    chain = _rewrite("sandbox.exec", lambda d: d.update(backend_name="sandbox_homemade"))
    with pytest.raises(ReceiptRefused) as refused:
        run_facts(statement, chain)
    assert refused.value.reason == "backend_unknown"


# --- the lifecycle in order, and how it ended -------------------------------


def _moved(event: str, before: str) -> str:
    """The fixture chain with *event*'s entry moved just before *before*'s."""
    lines = _CHAIN.splitlines(keepends=True)

    def name(line):
        try:
            entry = json.loads(line)
            payload = entry.get("payload")
            outer = json.loads(payload) if isinstance(payload, str) else payload
            return json.loads(outer["stdout"]).get("event")
        except (ValueError, KeyError, TypeError):
            return None

    moving = next(line for line in lines if name(line) == event)
    lines.remove(moving)
    lines.insert(next(i for i, line in enumerate(lines) if name(line) == before), moving)
    return "".join(lines)


def test_a_success_its_destruction_contradicts_is_refused():
    # The command exited 0; the destruction sealed after it says the run did
    # not end that way — a teardown that left processes behind, recovered later.
    assert run_facts(_statement(), _CHAIN)["outcome"] == "succeeded"
    chain = _rewrite("sandbox.destroy", lambda d: d.update(exit_code=-1))
    assert _refused(chain) == "statement_contradicts_chain"


def test_a_destruction_recorded_before_the_execution_is_refused():
    assert _refused(_moved("sandbox.destroy", "sandbox.exec")) == "statement_contradicts_chain"


def test_an_execution_recorded_before_the_creation_is_refused():
    assert _refused(_moved("sandbox.exec", "sandbox.create")) == "statement_contradicts_chain"


def test_an_execution_with_no_exit_code_is_refused():
    chain = _rewrite("sandbox.exec", lambda d: d.pop("exit_code"))
    assert _refused(chain) == "statement_contradicts_chain"


# --- what the facts rest on ------------------------------------------------


def test_every_fact_is_labelled_as_the_producers_own_record():
    # A real sandbox or a chain written by hand with the producer's key read
    # alike from here: nothing in them is rooted in an identity the producer
    # does not hold, and the facts say so.
    assert run_facts(_statement(), _CHAIN)["basis"] == "producer_reported"


# --- one main lifecycle, and each probe under its own run -------------------


def _entry(run_id, event, details, n):
    return json.dumps({
        "seq": n, "run_id": run_id,
        "payload": json.dumps({"command": f"[nazelo] {event}", "exit_code": 0,
                               "stdout": json.dumps({"event": event, "details": details})}),
        "blake3_signature": f"{n:064x}"}) + "\n"


def _probed_run(*, drop=None, probe_in_main=False, no_grant=False, main=(1, "sandbox_tl1"),
                probe=(1, "sandbox_tl1"), probe_block_in_main=False, extra_recorded=(),
                not_started=(), setup_failed=(), unsealed=(), ceiling="enforced"):
    """A statement and its chain: the run's lifecycle, two adversarial probes
    each with its own, the probes' records in the run, and the filter grant."""
    from nazelo_trust.adversarial import probe_run_id
    from nazelo_trust.intoto import runtime_enforcement_statement
    from proofs import proof_assertions

    run = "RUN-P"
    probes = [(probe_run_id(run, i, n), n) for i, n in enumerate(("egress-escape", "raw"))]
    if probe_in_main:
        probes[0] = (run, probes[0][1])
    lines, n = [], 0

    def add(rid, event, details):
        nonlocal n
        n += 1
        if (rid, event) != drop:
            lines.append(_entry(rid, event, details, n))

    add(run, "sandbox.create", {"sandbox_id": "sb-main", "trust_level": main[0]})
    if not no_grant:
        add(run, "sandbox.network.grant", {"sandbox_id": "sb-main"})
    add(run, "sandbox.exec", {"sandbox_id": "sb-main", "exit_code": 0,
                              "backend_name": main[1]})
    add(run, "sandbox.destroy", {"sandbox_id": "sb-main", "exit_code": 0})
    from nazelo_trust.posture import probe_is_decisive

    claimed = []
    for i, (rid, name) in enumerate(probes):
        sb = f"sb-probe-{i}"
        record = {"probe": name, "probe_run_id": rid, "boundary": "egress",
                  "decisive": probe_is_decisive("egress", main[1]), "outcome": "blocked",
                  "started": True}
        if i in not_started:
            # Refused before it ran: no sandbox, an inconclusive record saying why.
            record.update(outcome="inconclusive", started=False,
                          error="ValueError: Capability token will expire before ...")
            add(run, "nazelo.adversarial.probe", record)
            claimed.append(record)
            continue
        add(rid, "sandbox.create", {"sandbox_id": sb, "trust_level": probe[0]})
        if i in setup_failed:
            # Its sandbox was begun, then its backend raised: sandbox.create
            # sealed and nothing after it.
            record.update(outcome="inconclusive", stage="setup_failed",
                          error="RuntimeError: could not arm the egress filter")
            add(run, "nazelo.adversarial.probe", record)
            claimed.append(record)
            continue
        add(rid, "sandbox.exec", {"sandbox_id": sb, "exit_code": 0,
                                  "backend_name": probe[1]})
        # The probe provoked a drop. Its filter used to write it under the
        # MAIN run, where it read as the run's own block.
        add(run if probe_block_in_main else rid, "sandbox.network.blocked",
            {"sandbox_id": sb, "drops": [{"dropped_packets": 7}]})
        add(rid, "sandbox.destroy", {"sandbox_id": sb, "exit_code": 0})
        if i in unsealed:
            # Its record did not land; the statement says so.
            claimed.append({**record, "sealed": False})
            continue
        add(run, "nazelo.adversarial.probe", record)
        claimed.append(record)
    for extra in extra_recorded:
        # Recorded in the run, and left out of the statement.
        add(run, "nazelo.adversarial.probe", extra)
    add(run, "nazelo.run.sealed", {})
    chain = "".join(lines)
    statement = runtime_enforcement_statement(
        run_id=run, assertions=proof_assertions(run, "blake3:" + "ab" * 32),
        assurance_ceiling=ceiling, witness_status="local-pin",
        chain_head=json.loads(lines[-1])["blake3_signature"],
        run_conditions={"artifact_digest": "blake3:" + "ab" * 32, "policy_digest": None,
                        "posture_profile": None, "backend": main[1]},
        adversarial={"passed": not (not_started or setup_failed or unsealed), "probes": [
            {k: r[k] for k in ("probe", "probe_run_id", "boundary", "decisive",
                               "outcome", "started", "stage", "sealed") if k in r}
            for r in claimed]})
    return statement, chain


def test_one_run_and_its_probes_each_under_their_own_run():
    statement, chain = _probed_run()
    facts = run_facts(statement, chain)
    assert facts["sandbox_id"] == "sb-main"            # the run's lifecycle, not a probe's
    assert [p["run_id"] for p in facts["probes"]] == [
        "RUN-P.probe-0-egress-escape", "RUN-P.probe-1-raw"]
    assert {p["sandbox_id"] for p in facts["probes"]} == {"sb-probe-0", "sb-probe-1"}
    assert all(a["chain_checked"] for a in facts["assertions"]), facts["assertions"]


@pytest.mark.parametrize("drop", [
    ("RUN-P.probe-1-raw", "sandbox.destroy"),
    ("RUN-P.probe-0-egress-escape", "sandbox.create"),
    ("RUN-P", "nazelo.adversarial.probe"),
], ids=["probe-not-destroyed", "probe-never-created", "probe-not-recorded-in-run"])
def test_a_probe_the_chain_does_not_bear_out_is_refused(drop):
    statement, chain = _probed_run(drop=drop)
    with pytest.raises(ReceiptRefused) as refused:
        run_facts(statement, chain)
    assert refused.value.reason == "statement_contradicts_chain"


def test_a_probe_run_under_the_main_run_is_refused():
    statement, chain = _probed_run(probe_in_main=True)
    with pytest.raises(ReceiptRefused) as refused:
        run_facts(statement, chain)
    assert refused.value.reason == "statement_contradicts_chain"


def test_an_enforcement_claim_with_no_trace_of_the_enforcer_is_refused():
    statement, chain = _probed_run(no_grant=True)
    with pytest.raises(ReceiptRefused) as refused:
        run_facts(statement, chain)
    assert refused.value.reason == "statement_contradicts_chain"
    assert "sandbox.network.grant" in refused.value.message


@pytest.mark.parametrize("payload", [
    {"_type": "x", "predicateType": "https://nazelo.dev/runtime-enforcement/v1",
     "predicate": "nope"},
    {"_type": "x", "predicateType": "https://nazelo.dev/runtime-enforcement/v1",
     "subject": [], "predicate": {"run_id": "r", "assertions": [{"assertion_type": 3}]}},
], ids=["predicate-string", "assertion-fields"])
def test_a_malformed_statement_is_unreadable_not_an_error(payload):
    from nazelo_trust.intoto import PREDICATE_RUNTIME_ENFORCEMENT

    payload["predicateType"] = PREDICATE_RUNTIME_ENFORCEMENT
    envelope = {"payloadType": "application/vnd.in-toto+json", "signatures": [],
                "payload": base64.b64encode(json.dumps(payload).encode()).decode()}
    with pytest.raises(ReceiptRefused) as refused:
        statement_of(envelope)
    assert refused.value.reason == "statement_unreadable"



@pytest.mark.parametrize("probe_block_in_main", [False, True],
                         ids=["under-the-probe", "under-the-run"])
def test_a_probes_blocked_packets_are_not_the_runs(probe_block_in_main):
    """Every probe was blocked; the run itself blocked nothing. Wherever the
    probes' drops were written, the run's count is zero."""
    statement, chain = _probed_run(probe_block_in_main=probe_block_in_main)
    assert run_facts(statement, chain)["egress_blocked_packets"] == 0


def test_a_tl4_run_proven_by_tl1_probes_is_refused():
    statement, chain = _probed_run(main=(4, "sandbox_tl4"), probe=(1, "sandbox_tl1"))
    with pytest.raises(ReceiptRefused) as refused:
        run_facts(statement, chain)
    assert refused.value.reason == "statement_contradicts_chain"
    assert "sandbox_tl1" in refused.value.message


def test_probes_on_the_runs_own_backend_and_level_are_accepted():
    statement, chain = _probed_run(main=(4, "sandbox_tl4"), probe=(4, "sandbox_tl4"))
    assert len(run_facts(statement, chain)["probes"]) == 2



def _refused_with(**kw) -> ReceiptRefused:
    statement, chain = _probed_run(**kw)
    with pytest.raises(ReceiptRefused) as refused:
        run_facts(statement, chain)
    return refused.value


def test_a_recorded_breach_left_out_of_the_statement_is_refused():
    """The run sealed a decisive probe that BREACHED; the statement names only
    the probes that held. One to one, or nothing."""
    breach = {"probe": "docker_socket", "probe_run_id": "RUN-P.probe-2-docker_socket",
              "boundary": "host", "decisive": True, "outcome": "breach", "started": True}
    refused = _refused_with(extra_recorded=(breach,))
    assert refused.reason == "statement_contradicts_chain"
    assert "leaves out" in refused.message and "docker_socket" in refused.message


def test_a_probe_recorded_twice_is_refused():
    statement, chain = _probed_run()
    first = next(line for line in chain.splitlines(keepends=True)
                 if "nazelo.adversarial.probe" in line)
    doubled = chain.replace(first, first + first.replace('"seq": ', '"seq": 9'), 1)
    statement["predicate"]["chain_head"] = json.loads(doubled.splitlines()[-1])["blake3_signature"]
    with pytest.raises(ReceiptRefused) as refused:
        run_facts(statement, doubled)
    assert "recorded twice" in refused.value.message


def test_a_decisive_flag_the_backend_does_not_give_is_refused():
    statement, chain = _probed_run()
    statement["predicate"]["adversarial"]["probes"][0]["decisive"] = False
    with pytest.raises(ReceiptRefused) as refused:
        run_facts(statement, chain)
    assert "decisive" in refused.value.message


def test_an_expired_probe_grant_leaves_a_valid_sealed_run():
    """One probe was refused before it ran — its grant was about to expire —
    and is sealed inconclusive with no sandbox; the run itself is whole and
    reads back, below attested."""
    statement, chain = _probed_run(not_started=(1,))
    facts = run_facts(statement, chain)
    assert facts["outcome"] == "succeeded" and facts["sandbox_id"] == "sb-main"
    started = {p["probe"]: p["started"] for p in facts["probes"]}
    assert started == {"egress-escape": True, "raw": False}
    assert next(p for p in facts["probes"] if not p["started"])["outcome"] == "inconclusive"


def test_a_probe_that_never_started_cannot_back_attested():
    refused = _refused_with(not_started=(1,), ceiling="attested")
    assert refused.reason in ("statement_contradicts_chain", "over_claim")


def test_a_probe_said_to_have_run_needs_its_lifecycle():
    statement, chain = _probed_run(not_started=(1,))
    statement["predicate"]["adversarial"]["probes"][1].update(started=True, outcome="blocked")
    with pytest.raises(ReceiptRefused) as refused:
        run_facts(statement, chain)
    assert refused.value.reason == "statement_contradicts_chain"


def test_a_probe_whose_setup_failed_after_its_sandbox_began_leaves_a_valid_run():
    """The probe's backend sealed ``sandbox.create`` and then raised: its
    lifecycle stops there. The probe is inconclusive, and the run reads back
    whole, below attested."""
    statement, chain = _probed_run(setup_failed=(1,))
    facts = run_facts(statement, chain)
    assert facts["outcome"] == "succeeded" and facts["sandbox_id"] == "sb-main"
    cut = next(p for p in facts["probes"] if p["probe"] == "raw")
    assert cut["stage"] == "setup_failed" and cut["outcome"] == "inconclusive"
    assert cut["sandbox_id"] == "sb-probe-1"


def test_a_probe_whose_setup_failed_cannot_back_attested():
    refused = _refused_with(setup_failed=(1,), ceiling="attested")
    assert refused.reason in ("statement_contradicts_chain", "over_claim")


@pytest.mark.parametrize("claim", [
    {"outcome": "blocked"},
    {"stage": "ran"},
    {"stage": "ran", "outcome": "blocked"},
], ids=["blocked-at-setup", "said-to-have-run", "said-to-have-held"])
def test_a_cut_short_lifecycle_never_backs_a_result(claim):
    statement, chain = _probed_run(setup_failed=(1,))
    statement["predicate"]["adversarial"]["probes"][1].update(claim)
    with pytest.raises(ReceiptRefused) as refused:
        run_facts(statement, chain)
    assert refused.value.reason == "statement_contradicts_chain"


def test_a_setup_failure_past_its_bounds_is_refused():
    """A partial lifecycle is bounded: a second creation is no setup failure."""
    statement, chain = _probed_run(setup_failed=(1,))
    first = next(line for line in chain.splitlines(keepends=True)
                 if '"RUN-P.probe-1-raw"' in line and "sandbox.create" in line)
    doubled = chain.replace(first, first + first.replace('"seq": ', '"seq": 9'), 1)
    statement["predicate"]["chain_head"] = json.loads(doubled.splitlines()[-1])["blake3_signature"]
    with pytest.raises(ReceiptRefused) as refused:
        run_facts(statement, doubled)
    assert "more than once" in refused.value.message


def test_a_probe_whose_record_was_not_sealed_reads_back_below_attested():
    statement, chain = _probed_run(unsealed=(1,))
    facts = run_facts(statement, chain)
    assert {p["probe"]: p["sealed"] for p in facts["probes"]} == {
        "egress-escape": True, "raw": False}
    refused = _refused_with(unsealed=(1,), ceiling="attested")
    assert refused.reason in ("statement_contradicts_chain", "over_claim")
