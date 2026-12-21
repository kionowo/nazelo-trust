"""A witness backed by the CUSTOMER's own append-only registry.

This is the "bring your own registry" anchor: a network service the relying
party operates — NOT the local :class:`FileWitness` key-on-disk. It is for a
buyer who trusts only their own infrastructure and wants runs anchored there.

The registry receives a COMMITMENT (``sha256(head)``) — never attestation
content — and returns a receipt over a hash-chained entry
``entry_hash = sha256(prev_hash || commitment || sequence || observed_at ||
ledger_id)`` signed with the registry's key. The chained ``prev_hash`` is what
makes it append-only and tamper-evident: an auditor holding the registry's
history can follow the chain, and anyone can verify a single receipt against the
registry's public key without trusting the producer.
"""

from __future__ import annotations

import hashlib
from dataclasses import dataclass
from typing import Callable, Optional

from .witness import (
    HeadRecord,
    _canonical_json,
    _verify_log_signature,
    head_commitment,
)

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import serialization

LedgerTransport = Callable[[str, dict], dict]


@dataclass(frozen=True)
class LedgerReceipt:
    kind: str  # always "internal-ledger"
    ledger_id: str
    sequence: int
    observed_at: str        # ISO-8601, assigned by the registry
    commitment: str         # "sha256:<hex>" logged for the head
    prev_hash: str          # the registry head this entry chained onto ("" for genesis)
    entry_hash: str         # "sha256:<hex>" of the chained entry
    signature: str          # hex, the registry's signature over entry_hash bytes
    ledger_public_key_pem: str  # the key the registry presented (informational)
    head: str
    witness_id: str

    def as_dict(self) -> dict:
        return {
            "kind": self.kind,
            "ledger_id": self.ledger_id,
            "sequence": self.sequence,
            "observed_at": self.observed_at,
            "commitment": self.commitment,
            "prev_hash": self.prev_hash,
            "entry_hash": self.entry_hash,
            "signature": self.signature,
            "ledger_public_key_pem": self.ledger_public_key_pem,
            "head": self.head,
            "witness_id": self.witness_id,
        }


def _entry_hash(*, prev_hash: str, commitment: str, sequence: int,
                observed_at: str, ledger_id: str) -> str:
    """The chained entry hash — the value the registry signs. Deterministic so a
    third party recomputes it from the receipt's own fields."""
    canonical = _canonical_json({
        "prev_hash": prev_hash,
        "commitment": commitment,
        "sequence": sequence,
        "observed_at": observed_at,
        "ledger_id": ledger_id,
    })
    return "sha256:" + hashlib.sha256(canonical).hexdigest()


def _urllib_ledger_transport(url: str, body: dict) -> dict:
    import urllib.request

    req = urllib.request.Request(
        url.rstrip("/") + "/entries",
        data=_canonical_json(body),
        headers={"Content-Type": "application/json", "Accept": "application/json"},
        method="POST",
    )
    import json
    with urllib.request.urlopen(req, timeout=30) as resp:  # noqa: S310 — caller-chosen URL
        return json.loads(resp.read())


class HttpLedgerWitness:
    """A :class:`Witness` backed by a customer-operated append-only registry.

    ``transport`` is injectable so the integration is provable offline; the
    default posts the commitment to ``base_url``."""

    independent = True

    def __init__(
        self,
        *,
        base_url: str = "",
        transport: Optional[LedgerTransport] = None,
        witness_id: Optional[str] = None,
    ):
        self._base_url = base_url
        self._transport = transport or _urllib_ledger_transport
        self.witness_id = witness_id or (f"ledger:{base_url}" if base_url else "ledger")

    def cosign(self, head: HeadRecord) -> LedgerReceipt:
        commitment = head_commitment(head.head)
        # The commitment and nothing else, as --ledger-url promises: the run
        # id went along too, which told the registry which run each hash
        # belonged to.
        resp = self._transport(self._base_url, {"commitment": commitment})
        return LedgerReceipt(
            kind="internal-ledger",
            ledger_id=str(resp["ledger_id"]),
            sequence=int(resp["sequence"]),
            observed_at=str(resp["observed_at"]),
            commitment=commitment,
            prev_hash=str(resp.get("prev_hash", "")),
            entry_hash=str(resp["entry_hash"]),
            signature=str(resp["signature"]),
            ledger_public_key_pem=str(resp.get("public_key_pem", "")),
            head=head.head,
            witness_id=self.witness_id,
        )


def verify_ledger_receipt(
    receipt: LedgerReceipt,
    *,
    expected_head: str,
    ledger_public_key_pem: str,
) -> bool:
    """Third-party check against the REGISTRY's key (the relying party's own):
    the receipt commits to ``expected_head``, its chained entry hash is correctly
    derived, and the registry's signature over it verifies. Fail-closed."""
    if receipt.commitment != head_commitment(expected_head):
        return False
    recomputed = _entry_hash(
        prev_hash=receipt.prev_hash, commitment=receipt.commitment,
        sequence=receipt.sequence, observed_at=receipt.observed_at,
        ledger_id=receipt.ledger_id,
    )
    if recomputed != receipt.entry_hash:
        return False
    try:
        pub = serialization.load_pem_public_key(ledger_public_key_pem.encode())
        _verify_log_signature(pub, bytes.fromhex(receipt.signature),
                              receipt.entry_hash.encode())
    except (InvalidSignature, ValueError, TypeError):
        return False
    return True
