"""The SCITT anchor, proven offline against a reference Transparency Service.

A `FakeScittTS` holds its own key and issues genuine COSE_Sign1 Receipts carrying
genuine RFC 9162 Merkle inclusion proofs (draft-ietf-cose-merkle-tree-proofs-18).
Verification exercises real COSE/CBOR and real crypto against the TS's key — not
ours — with zero network.
"""

from __future__ import annotations

import base64
import hashlib

import pytest

cbor2 = pytest.importorskip("cbor2")

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ec

from nazelo_trust.witness import HeadRecord, head_commitment
from nazelo_trust.witness_scitt import (
    HDR_ALG, ALG_ES256, HDR_VDS, VDS_RFC9162_SHA256, HDR_VDP, VDP_INCLUSION,
    ScittReceipt,
    ScittWitness,
    _cose_sign1,
    verify_scitt_receipt,
)


# --- RFC 9162 (= RFC 6962) Merkle helpers, for the fake TS --------------------

def _leaf(entry: bytes) -> bytes:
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


def _path(m, leaves):
    if len(leaves) == 1:
        return []
    k = _lp2(len(leaves))
    if m < k:
        return _path(m, leaves[:k]) + [_mth(leaves[k:])]
    return _path(m - k, leaves[k:]) + [_mth(leaves[:k])]


class FakeScittTS:
    """A reference SCITT Transparency Service with its own signing key."""

    def __init__(self):
        self._key = ec.generate_private_key(ec.SECP256R1())
        self._leaves = []

    @property
    def public_key_pem(self) -> str:
        return self._key.public_key().public_bytes(
            serialization.Encoding.PEM,
            serialization.PublicFormat.SubjectPublicKeyInfo,
        ).decode()

    def register(self, url, signed_statement: bytes) -> bytes:
        index = len(self._leaves)
        self._leaves.append(_leaf(signed_statement))
        root = _mth(self._leaves)
        path = _path(index, self._leaves)
        proof = cbor2.dumps([len(self._leaves), index, path])  # bstr .cbor [...]
        protected = {HDR_ALG: ALG_ES256, HDR_VDS: VDS_RFC9162_SHA256}
        unprotected = {HDR_VDP: {VDP_INCLUSION: [proof]}}
        return _cose_sign1(protected, unprotected, root, self._key)


def _witness(ts: FakeScittTS) -> ScittWitness:
    return ScittWitness(base_url="https://scitt.example", transport=ts.register)


# --- the integration ----------------------------------------------------------


def test_cosign_returns_a_verifiable_scitt_receipt():
    ts = FakeScittTS()
    r = _witness(ts).cosign(HeadRecord(log_id="l", sequence=0,
                                       head="blake3:head", run_id="run-1"))
    assert isinstance(r, ScittReceipt) and r.kind == "scitt"
    assert r.scitt_version == "draft-ietf-scitt-architecture-22"
    assert verify_scitt_receipt(
        r, expected_head="blake3:head", ts_public_key_pem=ts.public_key_pem)


def test_only_a_commitment_is_placed_in_the_signed_statement():
    ts = FakeScittTS()
    head = "blake3:secret-artifact-and-policy"
    r = _witness(ts).cosign(HeadRecord(log_id="l", sequence=0, head=head, run_id="r"))
    ss = cbor2.loads(base64.b64decode(r.signed_statement_b64))
    payload = (ss.value if isinstance(ss, cbor2.CBORTag) else ss)[2]
    assert payload == bytes.fromhex(head_commitment(head).split(":", 1)[1])
    assert head.encode() not in base64.b64decode(r.signed_statement_b64)


def test_rejects_a_different_head():
    ts = FakeScittTS()
    r = _witness(ts).cosign(HeadRecord(log_id="l", sequence=0,
                                       head="blake3:head", run_id="r"))
    assert not verify_scitt_receipt(
        r, expected_head="blake3:OTHER", ts_public_key_pem=ts.public_key_pem)


def test_rejects_a_foreign_ts_key():
    ts = FakeScittTS()
    r = _witness(ts).cosign(HeadRecord(log_id="l", sequence=0,
                                       head="blake3:head", run_id="r"))
    other = FakeScittTS()
    assert not verify_scitt_receipt(
        r, expected_head="blake3:head", ts_public_key_pem=other.public_key_pem)


def test_rejects_a_tampered_receipt():
    ts = FakeScittTS()
    r = _witness(ts).cosign(HeadRecord(log_id="l", sequence=0,
                                       head="blake3:head", run_id="r"))
    raw = bytearray(base64.b64decode(r.receipt_b64))
    raw[-1] ^= 0x01  # corrupt the COSE signature
    bad = ScittReceipt(**{**r.as_dict(),
                         "receipt_b64": base64.b64encode(bytes(raw)).decode()})
    assert not verify_scitt_receipt(
        bad, expected_head="blake3:head", ts_public_key_pem=ts.public_key_pem)


def test_rejects_a_tampered_inclusion_proof():
    ts = FakeScittTS()
    # Two entries so the proof has a non-empty path to tamper with.
    w = _witness(ts)
    w.cosign(HeadRecord(log_id="l", sequence=0, head="blake3:h0", run_id="r"))
    r = w.cosign(HeadRecord(log_id="l", sequence=1, head="blake3:h1", run_id="r"))
    cose = cbor2.loads(base64.b64decode(r.receipt_b64))
    protected_b, unprotected, payload, sig = list(cose.value)
    proofs = list(unprotected[HDR_VDP][VDP_INCLUSION])
    tree_size, leaf_index, path = cbor2.loads(proofs[0])
    path = list(path)
    path[0] = b"\x00" * 32  # break the audit path (in the UNPROTECTED header)
    proofs[0] = cbor2.dumps([tree_size, leaf_index, path])
    unprotected = {**unprotected, HDR_VDP: {VDP_INCLUSION: proofs}}
    tampered_cose = cbor2.dumps(
        cbor2.CBORTag(cose.tag, [protected_b, unprotected, payload, sig]))
    bad = ScittReceipt(**{**r.as_dict(),
                         "receipt_b64": base64.b64encode(tampered_cose).decode()})
    # The COSE signature still checks (unprotected is unauthenticated), but the
    # tampered path no longer reconstructs the signed root — reject on that.
    assert not verify_scitt_receipt(
        bad, expected_head="blake3:h1", ts_public_key_pem=ts.public_key_pem)


def test_many_entries_each_stay_verifiable():
    ts = FakeScittTS()
    w = _witness(ts)
    receipts = [
        w.cosign(HeadRecord(log_id="l", sequence=i, head=f"blake3:h{i}", run_id="r"))
        for i in range(5)
    ]
    for i, r in enumerate(receipts):
        assert verify_scitt_receipt(
            r, expected_head=f"blake3:h{i}", ts_public_key_pem=ts.public_key_pem), i


class DetachedScittTS(FakeScittTS):
    """A Transparency Service as the drafts specify it: the Receipt's payload
    is detached (nil), and the verifier signs over the root it recomputes."""

    def register(self, url, signed_statement: bytes) -> bytes:
        receipt = cbor2.loads(super().register(url, signed_statement))
        protected_b, unprotected, _root, sig = list(receipt.value)
        return cbor2.dumps(cbor2.CBORTag(receipt.tag, [protected_b, unprotected, None, sig]))


def test_a_receipt_with_a_detached_payload_verifies():
    """The audit's finding: a deployed service's Receipt has no payload; the
    verifier read the payload as the root and could not verify one."""
    ts = DetachedScittTS()
    r = _witness(ts).cosign(HeadRecord(log_id="l", sequence=0,
                                       head="blake3:head", run_id="r"))
    assert verify_scitt_receipt(r, expected_head="blake3:head",
                                ts_public_key_pem=ts.public_key_pem)
    assert not verify_scitt_receipt(r, expected_head="blake3:other",
                                    ts_public_key_pem=ts.public_key_pem)


def test_a_detached_receipt_with_a_tampered_path_does_not_verify():
    ts = DetachedScittTS()
    w = _witness(ts)
    w.cosign(HeadRecord(log_id="l", sequence=0, head="blake3:h0", run_id="r"))
    r = w.cosign(HeadRecord(log_id="l", sequence=1, head="blake3:h1", run_id="r"))
    cose = cbor2.loads(base64.b64decode(r.receipt_b64))
    protected_b, unprotected, payload, sig = list(cose.value)
    tree_size, leaf_index, path = cbor2.loads(unprotected[HDR_VDP][VDP_INCLUSION][0])
    forged = cbor2.dumps([tree_size, leaf_index, [b"\x00" * 32] + list(path)[1:]])
    tampered = cbor2.dumps(cbor2.CBORTag(cose.tag, [
        protected_b, {HDR_VDP: {VDP_INCLUSION: [forged]}}, payload, sig]))
    bad = ScittReceipt(**{**r.as_dict(), "receipt_b64": base64.b64encode(tampered).decode()})
    assert not verify_scitt_receipt(bad, expected_head="blake3:h1",
                                    ts_public_key_pem=ts.public_key_pem)


def test_an_asynchronous_registration_is_polled_to_its_receipt():
    """SCRAPI lets a service queue the statement: 202 and a Location to poll,
    which answers 202 while running, then an operation status naming the
    entry, whose Receipt is fetched. That used to be read as a Receipt."""
    import http.server
    import threading

    ts = DetachedScittTS()
    state = {"polls": 0, "receipt": None}

    class H(http.server.BaseHTTPRequestHandler):
        def _send(self, code, body=b"", ctype=None, location=None):
            self.send_response(code)
            if ctype:
                self.send_header("Content-Type", ctype)
            if location:
                self.send_header("Location", location)
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def do_POST(self):
            stmt = self.rfile.read(int(self.headers["Content-Length"]))
            state["receipt"] = ts.register("", stmt)
            self._send(202, cbor2.dumps({"status": "running"}), "application/cbor",
                       location="/operations/op-1")

        def do_GET(self):
            if self.path == "/operations/op-1":
                state["polls"] += 1
                if state["polls"] < 2:
                    return self._send(202, b"", location="/operations/op-1")
                return self._send(200, cbor2.dumps(
                    {"status": "succeeded", "entryID": "e-1"}), "application/cbor")
            if self.path == "/entries/e-1":
                return self._send(200, state["receipt"], "application/cose")
            self._send(404)

        def log_message(self, *a):
            pass

    srv = http.server.HTTPServer(("127.0.0.1", 0), H)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    try:
        w = ScittWitness(base_url=f"http://127.0.0.1:{srv.server_port}")
        w.poll_interval_s = 0.01
        r = w.cosign(HeadRecord(log_id="l", sequence=0, head="blake3:head", run_id="r"))
    finally:
        srv.shutdown()
    assert state["polls"] == 2
    assert verify_scitt_receipt(r, expected_head="blake3:head",
                                ts_public_key_pem=ts.public_key_pem)


def test_fits_the_run_usage_pattern():
    ts = FakeScittTS()
    w = _witness(ts)
    assert w.witness_id.startswith("scitt:")
    r = w.cosign(HeadRecord(log_id="l", sequence=0, head="blake3:head", run_id="r"))
    d = r.as_dict()
    assert d["kind"] == "scitt" and "receipt_b64" in d
