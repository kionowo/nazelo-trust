"""EAT (RFC 9711) posture token — projection, signing, and cross-check."""
import json

import pytest

from nazelo_trust.eat import (NAZELO_POSTURE_PROFILE, decode_eat_jwt,
                              encode_eat_jwt, posture_eat_claims, public_key_hex,
                              verify_eat_against_statement)

# a deterministic 32-byte Ed25519 seed (hex) — no key file needed for the unit test
SEED = "11" * 32


def _statement():
    return {
        "_type": "https://in-toto.io/Statement/v1",
        "subject": [{"name": "artifact", "digest": {"blake3": "blake3:aa"}},
                    {"name": "policy", "digest": {"blake3": "blake3:bb"}}],
        "predicateType": "https://theaistep.com/nazelo-trust/runtime-enforcement/v1",
        "predicate": {
            "run_id": "RUN-1", "assurance_ceiling": "enforced",
            "witness_status": "external:rekor-9", "chain_head": "HEAD9",
            "run_conditions": {"backend": "sandbox_tl1", "posture_profile": "dev",
                               "setup_capabilities": ["CAP_SYS_ADMIN"],
                               "egress_governed": True},
            "binding": {"artifact_digest": "blake3:aa", "policy_digest": "blake3:bb",
                        "posture_profile": "dev", "backend": "sandbox_tl1"},
            "assertions": [
                {"assertion_type": "egress.enforced", "assurance_class": "enforced"},
                {"assertion_type": "posture.adversarial", "assurance_class": "enforced",
                 "enforcement_status": "enforced", "completeness_scope": "all blocked"},
            ],
        },
    }


def test_projection_maps_the_posture():
    c = posture_eat_claims(_statement(), issued_at=1_800_000_000)
    assert c["eat_profile"] == NAZELO_POSTURE_PROFILE
    assert c["cti"] == "RUN-1" and c["ueid"] == "blake3:aa" and c["eat_nonce"] == "HEAD9"
    np = c["nazelo_posture"]
    assert np["assurance"] == "enforced" and np["backend"] == "sandbox_tl1"
    assert np["trust_perimeter"]["setup_capabilities"] == ["CAP_SYS_ADMIN"]
    assert np["adversarial"]["enforcement_status"] == "enforced"
    assert np["assertions"]["egress.enforced"] == "enforced"


def test_sign_verify_roundtrip_and_cross_check():
    c = posture_eat_claims(_statement(), issued_at=1_800_000_000)
    tok = encode_eat_jwt(c, SEED)
    pub = public_key_hex(SEED)
    assert decode_eat_jwt(tok, pub) == c
    ok, probs = verify_eat_against_statement(decode_eat_jwt(tok, pub), _statement())
    assert ok and not probs


def test_wrong_key_is_rejected():
    tok = encode_eat_jwt(posture_eat_claims(_statement(), issued_at=1), SEED)
    with pytest.raises(ValueError):
        decode_eat_jwt(tok, "00" * 32)


def test_cross_check_catches_a_mismatched_statement():
    c = posture_eat_claims(_statement(), issued_at=1)
    other = _statement()
    other["predicate"]["chain_head"] = "DIFFERENT"
    ok, probs = verify_eat_against_statement(c, other)
    assert not ok and any("eat_nonce" in p for p in probs)


def test_cross_check_catches_an_over_claim():
    c = posture_eat_claims(_statement(), issued_at=1)
    c["nazelo_posture"]["assurance"] = "attested"     # tampered above the real ceiling
    ok, probs = verify_eat_against_statement(c, _statement())
    assert not ok and any("assurance" in p for p in probs)


def test_tampered_body_breaks_the_signature():
    c = posture_eat_claims(_statement(), issued_at=1)
    tok = encode_eat_jwt(c, SEED)
    h, _body, s = tok.split(".")
    import base64
    forged = base64.urlsafe_b64encode(json.dumps(
        {**c, "cti": "EVIL"}).encode()).decode().rstrip("=")
    with pytest.raises(ValueError):
        decode_eat_jwt(f"{h}.{forged}.{s}", public_key_hex(SEED))
