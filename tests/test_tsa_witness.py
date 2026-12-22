"""The RFC 3161 TSA anchor.

Offline coverage uses a REAL token recorded from a public TSA (DigiCert) — so the
verification path is exercised against genuine CMS, not a mock. A live opt-in
test re-checks against a real TSA on demand. RFC 3161 sends only the hash, so the
privacy invariant is a property of the protocol itself.
"""

from __future__ import annotations

import base64
import hashlib
import json
import os
from pathlib import Path

import pytest

from nazelo_trust.witness import HeadRecord
from nazelo_trust.witness_tsa import (
    TsaReceipt,
    TsaWitness,
    _build_request,
    verify_tsa_receipt,
)

_FIXTURE = Path(__file__).parent / "fixtures_tsa.json"


def _load_fixture():
    data = json.loads(_FIXTURE.read_text())
    return data["head"], TsaReceipt(**data["receipt"])


def _fixture_token():
    from asn1crypto import cms, tsp  # noqa: F401 — tsp registers TSTInfo
    _head, receipt = _load_fixture()
    return cms.ContentInfo.load(base64.b64decode(receipt.token_b64))


def _fixture_nonce() -> int:
    return _fixture_token()["content"]["encap_content_info"]["content"].parsed["nonce"].native


def _replaying(url, der):
    """A TSA that answers every request with the recorded token."""
    from asn1crypto import tsp
    return tsp.TimeStampResp({"status": {"status": "granted"},
                              "time_stamp_token": _fixture_token()}).dump()


def test_a_token_for_another_request_is_refused():
    """The audit's finding: the nonce sent was never compared with the one
    the token carries, so any token the TSA once issued was accepted — a
    replay. RFC 3161 requires the request's nonce to come back."""
    w = TsaWitness(base_url="http://tsa.example", transport=_replaying)
    with pytest.raises(ValueError, match="nonce"):
        w.cosign(HeadRecord(log_id="l", sequence=0, head="blake3:x", run_id="run-1"))


def test_the_stated_time_is_the_tsas_gen_time():
    head, receipt = _load_fixture()
    moved = TsaReceipt(**{**receipt.as_dict(), "observed_at": "2020-01-01T00:00:00+00:00"})
    assert not verify_tsa_receipt(moved, expected_head=head)


def test_sha1_is_not_accepted():
    from nazelo_trust.witness_tsa import _hash_for
    with pytest.raises(ValueError):
        _hash_for("sha1")


def test_content_that_is_not_a_tstinfo_is_not_a_timestamp():
    """Signed CMS content of another type (here, the same bytes relabelled as
    plain data) is not a timestamp, whatever signs it."""
    from asn1crypto import cms
    head, receipt = _load_fixture()
    token = _fixture_token()
    eci = token["content"]["encap_content_info"]
    relabelled = cms.EncapsulatedContentInfo({
        "content_type": "data",
        "content": cms.ParsableOctetString(eci["content"].contents)})
    signed = token["content"].copy()
    signed["encap_content_info"] = relabelled
    swapped = cms.ContentInfo({"content_type": "signed_data", "content": signed})
    bad = TsaReceipt(**{**receipt.as_dict(),
                        "token_b64": base64.b64encode(swapped.dump()).decode()})
    assert not verify_tsa_receipt(bad, expected_head=head)


def test_recorded_real_token_verifies_against_the_expected_head():
    head, receipt = _load_fixture()
    assert verify_tsa_receipt(receipt, expected_head=head)


def test_recorded_token_is_rejected_for_a_different_head():
    _head, receipt = _load_fixture()
    assert not verify_tsa_receipt(receipt, expected_head="blake3:not-the-timestamped-head")


def test_a_tampered_token_is_rejected():
    head, receipt = _load_fixture()
    raw = bytearray(base64.b64decode(receipt.token_b64))
    raw[-1] ^= 0x01  # flip a byte of the CMS token
    tampered = TsaReceipt(**{**receipt.as_dict(),
                            "token_b64": base64.b64encode(bytes(raw)).decode()})
    assert not verify_tsa_receipt(tampered, expected_head=head)


def test_request_carries_only_the_hash_never_the_head():
    # RFC 3161 timestamps a digest: the head text must never appear in the DER.
    head = "blake3:secret-artifact-and-policy-that-must-not-leak"
    digest = hashlib.sha256(head.encode()).digest()
    der = _build_request(digest, nonce=12345)
    assert digest in der            # the hash is what we timestamp
    assert head.encode() not in der  # the preimage never leaves


def test_witness_sends_only_the_request_and_fits_the_run_pattern():
    head, fixture = _load_fixture()
    sent = {}

    def stub(url, der):
        sent["der"] = der
        # Return the recorded real token (its content is irrelevant to this check).
        from asn1crypto import cms, tsp
        token = cms.ContentInfo.load(base64.b64decode(fixture.token_b64))
        return tsp.TimeStampResp({
            "status": {"status": "granted"},
            "time_stamp_token": token,
        }).dump()

    class _Witness(TsaWitness):
        # The recorded token answered another request, so its nonce is that
        # request's. Asking with it is what lets the replayed token through.
        @staticmethod
        def _nonce(head):
            return _fixture_nonce()

    w = _Witness(base_url="http://tsa.example", transport=stub)
    probe_head = "blake3:another-secret"
    r = w.cosign(HeadRecord(log_id="l", sequence=0, head=probe_head, run_id="run-1"))
    assert probe_head.encode() not in sent["der"]
    assert r.commitment == "sha256:" + hashlib.sha256(probe_head.encode()).hexdigest()
    assert r.as_dict()["kind"] == "rfc3161-tsa"
    assert w.witness_id.startswith("tsa:")


@pytest.mark.skipif(
    not os.environ.get("NAZELO_TRUST_TSA_URL"),
    reason="live TSA test — set NAZELO_TRUST_TSA_URL (e.g. http://timestamp.digicert.com)",
)
def test_live_tsa_roundtrip_verifies():
    url = os.environ["NAZELO_TRUST_TSA_URL"]
    head = "blake3:nazelo-trust-tsa-live-test"
    r = TsaWitness(base_url=url).cosign(
        HeadRecord(log_id="l", sequence=0, head=head, run_id="live"))
    assert verify_tsa_receipt(r, expected_head=head)
    assert not verify_tsa_receipt(r, expected_head="blake3:OTHER")
