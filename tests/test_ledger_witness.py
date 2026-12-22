"""The customer's own append-only registry anchor, proven offline.

A `FakeLedger` stands in for a registry the customer operates: it holds its own
key, keeps a hash chain (prev_hash), and signs each chained entry. Verification
against ITS key — not ours, and not a local file — is the point.
"""

from __future__ import annotations

from witnesses import FakeLedger

from nazelo_trust.witness import HeadRecord, head_commitment
from nazelo_trust.witness_ledger import (
    HttpLedgerWitness,
    LedgerReceipt,
    verify_ledger_receipt,
)


def _witness(led: FakeLedger) -> HttpLedgerWitness:
    return HttpLedgerWitness(base_url="https://ledger.customer.example", transport=led.submit)


def test_cosign_returns_a_verifiable_ledger_receipt():
    led = FakeLedger()
    r = _witness(led).cosign(HeadRecord(log_id="l", sequence=0,
                                        head="blake3:head", run_id="run-1"))
    assert isinstance(r, LedgerReceipt) and r.kind == "internal-ledger"
    assert verify_ledger_receipt(r, expected_head="blake3:head",
                                 ledger_public_key_pem=led.public_key_pem)


def test_only_a_commitment_reaches_the_registry():
    captured = {}

    def spy(url, body):
        captured["body"] = body
        return FakeLedger().submit(url, body)

    head = "blake3:private-content-do-not-expose"
    HttpLedgerWitness(base_url="x", transport=spy).cosign(
        HeadRecord(log_id="l", sequence=0, head=head, run_id="r"))
    import json
    assert head not in json.dumps(captured["body"])
    assert captured["body"]["commitment"] == head_commitment(head)


def test_rejects_a_different_head():
    led = FakeLedger()
    r = _witness(led).cosign(HeadRecord(log_id="l", sequence=0,
                                        head="blake3:head", run_id="r"))
    assert not verify_ledger_receipt(r, expected_head="blake3:OTHER",
                                     ledger_public_key_pem=led.public_key_pem)


def test_rejects_a_foreign_registry_key():
    led = FakeLedger()
    r = _witness(led).cosign(HeadRecord(log_id="l", sequence=0,
                                        head="blake3:head", run_id="r"))
    other = FakeLedger()
    assert not verify_ledger_receipt(r, expected_head="blake3:head",
                                     ledger_public_key_pem=other.public_key_pem)


def test_rejects_a_tampered_entry_hash():
    led = FakeLedger()
    r = _witness(led).cosign(HeadRecord(log_id="l", sequence=0,
                                        head="blake3:head", run_id="r"))
    bad = LedgerReceipt(**{**r.as_dict(), "sequence": r.sequence + 99})
    # The entry hash no longer matches the (mutated) fields.
    assert not verify_ledger_receipt(bad, expected_head="blake3:head",
                                     ledger_public_key_pem=led.public_key_pem)


def test_chain_advances_and_each_entry_stays_verifiable():
    led = FakeLedger()
    w = _witness(led)
    receipts = [w.cosign(HeadRecord(log_id="l", sequence=i, head=f"blake3:h{i}",
                                    run_id="r")) for i in range(4)]
    # Append-only: each entry chains onto the previous one's hash.
    for i in range(1, 4):
        assert receipts[i].prev_hash == receipts[i - 1].entry_hash
    for i, r in enumerate(receipts):
        assert verify_ledger_receipt(r, expected_head=f"blake3:h{i}",
                                     ledger_public_key_pem=led.public_key_pem)
