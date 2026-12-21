"""The independent transparency-log witness, proven end to end OFFLINE.

The goal here is to prove we correctly CALL an external registry and verify its
receipt against the LOG's key (not ours) — without any network and without ever
exposing attestation content. A `FakeRekorLog` stands in for a real Rekor: it
holds its own ECDSA key, builds real Signed Entry Timestamps and real RFC 6962
Merkle inclusion proofs, so verification exercises real cryptography against a
key we treat as external.
"""

from __future__ import annotations

import base64
import hashlib
import json
import os

import pytest

from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec

from nazelo_trust.witness import (
    HeadRecord,
    RekorWitness,
    TransparencyReceipt,
    head_commitment,
    verify_transparency_receipt,
)


# --- a minimal, faithful RFC 6962 Merkle tree over leaf hashes ---------------


def _leaf_hash(entry: bytes) -> bytes:
    return hashlib.sha256(b"\x00" + entry).digest()


def _node(l: bytes, r: bytes) -> bytes:
    return hashlib.sha256(b"\x01" + l + r).digest()


def _lp2(n: int) -> int:
    k = 1
    while (k << 1) < n:
        k <<= 1
    return k


def _mth(leaves):
    if len(leaves) == 1:
        return leaves[0]
    k = _lp2(len(leaves))
    return _node(_mth(leaves[:k]), _mth(leaves[k:]))


def _path(m: int, leaves):
    if len(leaves) == 1:
        return []
    k = _lp2(len(leaves))
    if m < k:
        return _path(m, leaves[:k]) + [_mth(leaves[k:])]
    return _path(m - k, leaves[k:]) + [_mth(leaves[:k])]


class FakeRekorLog:
    """Stands in for an independent transparency service. Its key is NOT ours —
    verification against it is what proves the anchor is external."""

    def __init__(self):
        self._key = ec.generate_private_key(ec.SECP256R1())
        self._leaves = []          # list of RFC6962 leaf hashes
        self._integrated_time = 1_700_000_000
        pub_der = self._key.public_key().public_bytes(
            serialization.Encoding.DER,
            serialization.PublicFormat.SubjectPublicKeyInfo,
        )
        self.log_id = hashlib.sha256(pub_der).hexdigest()

    @property
    def public_key_pem(self) -> str:
        return self._key.public_key().public_bytes(
            serialization.Encoding.PEM,
            serialization.PublicFormat.SubjectPublicKeyInfo,
        ).decode()

    def submit(self, url, body: dict) -> dict:
        # The transport receives the canonical entry; the log stores its bytes.
        body_bytes = json.dumps(body, sort_keys=True, separators=(",", ":")).encode()
        body_b64 = base64.b64encode(body_bytes).decode()
        index = len(self._leaves)
        self._leaves.append(_leaf_hash(body_bytes))

        root = _mth(self._leaves)
        proof = _path(index, self._leaves)

        set_msg = json.dumps({
            "body": body_b64,
            "integratedTime": self._integrated_time,
            "logID": self.log_id,
            "logIndex": index,
        }, sort_keys=True, separators=(",", ":")).encode()
        sig = self._key.sign(set_msg, ec.ECDSA(hashes.SHA256()))

        # The log's signed checkpoint over (tree size, root), as Rekor sends it:
        # a signed note whose signature line is "— <name> b64(hint ‖ sig)".
        note = (f"fake-rekor - 1\n{len(self._leaves)}\n"
                f"{base64.b64encode(root).decode()}\n")
        hint = hashlib.sha256(bytes.fromhex(self.log_id)).digest()[:4]
        note_sig = self._key.sign(note.encode(), ec.ECDSA(hashes.SHA256()))
        checkpoint = (note + "\n— fake-rekor "
                      + base64.b64encode(hint + note_sig).decode() + "\n")

        return {
            f"uuid-{index}": {
                "body": body_b64,
                "logID": self.log_id,
                "logIndex": index,
                "integratedTime": self._integrated_time,
                "logPublicKeyPEM": self.public_key_pem,
                "verification": {
                    "signedEntryTimestamp": base64.b64encode(sig).decode(),
                    "inclusionProof": {
                        "logIndex": index,
                        "treeSize": len(self._leaves),
                        "rootHash": root.hex(),
                        "hashes": [h.hex() for h in proof],
                        "checkpoint": checkpoint,
                    },
                },
            }
        }


def _witness(log: FakeRekorLog) -> RekorWitness:
    return RekorWitness(base_url="https://log.example", transport=log.submit)


# --- the merkle round-trip our verifier depends on ---------------------------


def test_rfc6962_root_matches_for_trees_of_growing_size():
    from nazelo_trust.witness import _root_from_inclusion_proof

    leaves = [_leaf_hash(bytes([i])) for i in range(1, 6)]
    for size in range(1, 6):
        subset = leaves[:size]
        root = _mth(subset)
        for m in range(size):
            recomputed = _root_from_inclusion_proof(
                m, size, subset[m], _path(m, subset))
            assert recomputed == root, f"size={size} m={m}"


# --- the integration: we call an external registry and verify its receipt ----


def test_cosign_returns_a_verifiable_transparency_receipt():
    log = FakeRekorLog()
    r = _witness(log).cosign(HeadRecord(log_id="l", sequence=0,
                                        head="blake3:head", run_id="run-1"))
    assert isinstance(r, TransparencyReceipt)
    assert r.kind == "transparency-log"
    # Verifies against the LOG's key — the anchor a relying party trusts.
    assert verify_transparency_receipt(
        r, expected_head="blake3:head", log_public_key_pem=log.public_key_pem)


def test_only_a_commitment_leaves_the_machine_never_the_content():
    # The one privacy invariant: the log receives the sha256 of the head and
    # NOTHING that reveals the head or the attestation behind it.
    captured = {}

    def spy(url, body):
        captured["body"] = body
        return FakeRekorLog().submit(url, body)

    head = "blake3:super-secret-artifact-and-policy"
    RekorWitness(base_url="x", transport=spy).cosign(
        HeadRecord(log_id="l", sequence=0, head=head, run_id="r"))

    blob = json.dumps(captured["body"])
    assert head not in blob                       # the head itself never appears
    assert "super-secret" not in blob             # nor any preimage of it
    # What IS sent is exactly the commitment.
    assert captured["body"]["spec"]["data"]["hash"]["value"] == \
        head_commitment(head).split(":", 1)[1]


def test_verification_rejects_a_different_head():
    log = FakeRekorLog()
    r = _witness(log).cosign(HeadRecord(log_id="l", sequence=0,
                                        head="blake3:head", run_id="r"))
    assert not verify_transparency_receipt(
        r, expected_head="blake3:OTHER", log_public_key_pem=log.public_key_pem)


def test_verification_rejects_a_foreign_log_key():
    log = FakeRekorLog()
    r = _witness(log).cosign(HeadRecord(log_id="l", sequence=0,
                                        head="blake3:head", run_id="r"))
    other = FakeRekorLog()  # a different log's key must not validate this receipt
    assert not verify_transparency_receipt(
        r, expected_head="blake3:head", log_public_key_pem=other.public_key_pem)


def test_verification_rejects_a_tampered_set():
    log = FakeRekorLog()
    r = _witness(log).cosign(HeadRecord(log_id="l", sequence=0,
                                        head="blake3:head", run_id="r"))
    # Flip a byte of the signed entry timestamp.
    bad_set = bytearray(base64.b64decode(r.set_b64))
    bad_set[-1] ^= 0x01
    tampered = TransparencyReceipt(**{**r.as_dict(),
                                      "set_b64": base64.b64encode(bytes(bad_set)).decode()})
    assert not verify_transparency_receipt(
        tampered, expected_head="blake3:head", log_public_key_pem=log.public_key_pem)


def test_verification_rejects_a_tampered_inclusion_proof():
    log = FakeRekorLog()
    r = _witness(log).cosign(HeadRecord(log_id="l", sequence=0,
                                        head="blake3:head", run_id="r"))
    bad = dict(r.inclusion_proof)
    bad["root_hash"] = "00" * 32
    tampered = TransparencyReceipt(**{**r.as_dict(), "inclusion_proof": bad})
    assert not verify_transparency_receipt(
        tampered, expected_head="blake3:head", log_public_key_pem=log.public_key_pem)


def test_an_inclusion_proof_is_anchored_to_the_logs_signed_checkpoint():
    """The audit's finding: the proof was compared with the root_hash in the
    SAME response, so a response could carry any proof and the root it
    recomputes. A root must be the one the log signed in its checkpoint."""
    log = FakeRekorLog()
    r = _witness(log).cosign(HeadRecord(log_id="l", sequence=0,
                                        head="blake3:head", run_id="r"))
    # A proof for a two-leaf tree the log never signed, self-consistent: the
    # leaf hashed with a made-up sibling, and the root that gives.
    leaf = _leaf_hash(base64.b64decode(r.body_b64))
    sibling = hashlib.sha256(b"made up").digest()
    forged = {"log_index": 0, "tree_size": 2, "root_hash": _node(leaf, sibling).hex(),
              "hashes": [sibling.hex()], "checkpoint": r.inclusion_proof["checkpoint"]}
    tampered = TransparencyReceipt(**{**r.as_dict(), "inclusion_proof": forged})
    assert not verify_transparency_receipt(
        tampered, expected_head="blake3:head", log_public_key_pem=log.public_key_pem)

    for checkpoint in (None, "", r.inclusion_proof["checkpoint"].replace("—", "-")):
        unanchored = TransparencyReceipt(**{**r.as_dict(), "inclusion_proof": {
            **r.inclusion_proof, "checkpoint": checkpoint}})
        assert not verify_transparency_receipt(
            unanchored, expected_head="blake3:head", log_public_key_pem=log.public_key_pem)

    # A checkpoint signed by another log's key anchors nothing here.
    other = FakeRekorLog()
    other_r = RekorWitness(base_url="x", transport=other.submit).cosign(
        HeadRecord(log_id="l", sequence=0, head="blake3:head", run_id="r"))
    swapped = TransparencyReceipt(**{**r.as_dict(), "inclusion_proof": {
        **r.inclusion_proof, "checkpoint": other_r.inclusion_proof["checkpoint"]}})
    assert not verify_transparency_receipt(
        swapped, expected_head="blake3:head", log_public_key_pem=log.public_key_pem)


def test_a_receipt_naming_another_log_is_refused():
    log = FakeRekorLog()
    r = _witness(log).cosign(HeadRecord(log_id="l", sequence=0,
                                        head="blake3:head", run_id="r"))
    evil = TransparencyReceipt(**{**r.as_dict(), "log_id": "evil"})
    assert not verify_transparency_receipt(
        evil, expected_head="blake3:head", log_public_key_pem=log.public_key_pem)


def test_missing_inclusion_proof_is_refused_when_required():
    log = FakeRekorLog()
    r = _witness(log).cosign(HeadRecord(log_id="l", sequence=0,
                                        head="blake3:head", run_id="r"))
    no_proof = TransparencyReceipt(**{**r.as_dict(), "inclusion_proof": None})
    # Fail-closed by default...
    assert not verify_transparency_receipt(
        no_proof, expected_head="blake3:head", log_public_key_pem=log.public_key_pem)
    # ...unless the relying party explicitly accepts a SET-only receipt.
    assert verify_transparency_receipt(
        no_proof, expected_head="blake3:head",
        log_public_key_pem=log.public_key_pem, require_inclusion=False)


def test_many_entries_each_stay_verifiable_as_the_tree_grows():
    log = FakeRekorLog()
    w = _witness(log)
    receipts = [
        w.cosign(HeadRecord(log_id="l", sequence=i, head=f"blake3:h{i}", run_id="r"))
        for i in range(5)
    ]
    for i, r in enumerate(receipts):
        assert verify_transparency_receipt(
            r, expected_head=f"blake3:h{i}",
            log_public_key_pem=log.public_key_pem), f"entry {i}"


def test_witness_satisfies_the_run_usage_pattern():
    # run.py calls witness.cosign(head) then reads witness.witness_id and
    # receipt.as_dict(). A transparency witness must fit that unchanged.
    log = FakeRekorLog()
    w = _witness(log)
    assert w.witness_id.startswith("rekor:")
    r = w.cosign(HeadRecord(log_id="l", sequence=0, head="blake3:head", run_id="r"))
    d = r.as_dict()
    assert d["kind"] == "transparency-log" and "set_b64" in d


# --- LIVE: a real submission to a real Rekor, opt-in only --------------------
# Never runs in CI (no env var, no network). Set NAZELO_TRUST_REKOR_URL to a
# STAGING log (e.g. https://rekor.sigstage.dev) to exercise the real path. Only a
# commitment (sha256 of a synthetic head) is logged — never any real content.


@pytest.mark.skipif(
    not os.environ.get("NAZELO_TRUST_REKOR_URL"),
    reason="live Rekor test — set NAZELO_TRUST_REKOR_URL (use a STAGING log)",
)
def test_live_submission_to_a_real_rekor_verifies_against_the_logs_own_key():
    import urllib.request

    base = os.environ["NAZELO_TRUST_REKOR_URL"].rstrip("/")
    head = "blake3:nazelo-trust-live-test-do-not-treat-as-real"
    sent = {}

    w = RekorWitness(base_url=base)
    orig = w._transport

    def spy(url, body):
        sent["body"] = body
        return orig(url, body)

    w._transport = spy
    receipt = w.cosign(HeadRecord(log_id="l", sequence=0, head=head, run_id="live"))

    # Privacy invariant holds on the wire against the REAL log too.
    assert head not in json.dumps(sent["body"])
    assert sent["body"]["spec"]["data"]["hash"]["value"] == \
        head_commitment(head).split(":", 1)[1]

    # Verify the receipt against the log's OWN published key — not ours.
    with urllib.request.urlopen(base + "/api/v1/log/publicKey", timeout=15) as resp:
        log_pk = resp.read().decode()
    assert verify_transparency_receipt(
        receipt, expected_head=head, log_public_key_pem=log_pk)
    assert receipt.inclusion_proof is not None  # a real log returns a Merkle proof
