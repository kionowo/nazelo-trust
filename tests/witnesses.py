"""Witnesses for tests: a registry the customer operates, standing in for any
independently operated anchor.

`FakeLedger` holds its own key, keeps a hash chain (prev_hash), and signs each
chained entry — the receipt verifies against ITS key, never the producer's.
`RemoteWitness` is an `HttpLedgerWitness` in front of one, with the key a
relying party pins to check it.
"""

from __future__ import annotations

import hashlib

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ed25519

from nazelo_trust.witness_ledger import HttpLedgerWitness, _entry_hash


class FakeLedger:
    """A customer-operated append-only ledger with its own signing key."""

    def __init__(self):
        self._key = ed25519.Ed25519PrivateKey.generate()
        self._seq = 0
        self._head = ""  # genesis
        pub_der = self._key.public_key().public_bytes(
            serialization.Encoding.DER,
            serialization.PublicFormat.SubjectPublicKeyInfo,
        )
        self.ledger_id = hashlib.sha256(pub_der).hexdigest()[:16]

    @property
    def public_key_pem(self) -> str:
        return self._key.public_key().public_bytes(
            serialization.Encoding.PEM,
            serialization.PublicFormat.SubjectPublicKeyInfo,
        ).decode()

    def submit(self, url, body: dict) -> dict:
        seq = self._seq
        observed_at = f"2026-08-17T00:00:{seq:02d}+00:00"
        entry = _entry_hash(prev_hash=self._head, commitment=body["commitment"],
                            sequence=seq, observed_at=observed_at,
                            ledger_id=self.ledger_id)
        sig = self._key.sign(entry.encode()).hex()
        resp = {
            "ledger_id": self.ledger_id,
            "sequence": seq,
            "observed_at": observed_at,
            "prev_hash": self._head,
            "entry_hash": entry,
            "signature": sig,
            "public_key_pem": self.public_key_pem,
        }
        self._seq += 1
        self._head = entry  # append-only: the chain advances
        return resp


class RemoteWitness:
    """An independent witness: an `HttpLedgerWitness` over a `FakeLedger`."""

    def __init__(self, witness_id: str = "ledger-test"):
        self.ledger = FakeLedger()
        self._witness = HttpLedgerWitness(base_url="https://ledger.customer.example",
                                          transport=self.ledger.submit,
                                          witness_id=witness_id)
        self.witness_id = witness_id
        self.independent = self._witness.independent

    def cosign(self, head):
        return self._witness.cosign(head)

    @property
    def trusted_key(self) -> str:
        """What a relying party pins to verify this witness's receipts."""
        return self.ledger.public_key_pem
