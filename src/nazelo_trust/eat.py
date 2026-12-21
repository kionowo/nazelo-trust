"""EAT — the posture as a portable RATS token (`nazelo-posture/v1`).

A projection, not a new source of truth. The authority is Litatoli's sealed chain
and the in-toto statement; the EAT makes the **posture** of a run readable by a
generic RATS verifier (RFC 9711), and is the clean base a later TRACE profile
builds on. It never replaces Litatoli or in-toto — it re-states, in a standard
token, what they already prove, and points back at them (`eat_nonce` = the sealed
chain head; the profile claim carries the verify command).

Encoding: **EAT-as-JWT** (RFC 9711 §7), EdDSA (Ed25519) over the compact JWS. The
producer identity is the SAME Ed25519 key that signs the chain / DSSE, so a
relying party pins one key for the chain, the DSSE and the EAT.

Standard claims used (RFC 9711 / RFC 8392 where they map): `eat_profile`, `cti`
(token id = run_id), `iat`, `ueid` (the attested artifact), `eat_nonce` (the
sealed chain head, for freshness), `measurements` (the run's digests). The
naZelo-specific posture lives under one profile-namespaced claim, `nazelo_posture`
— RFC 9711 explicitly allows profile-defined claims.
"""

from __future__ import annotations

import base64
import json
from typing import Optional, Tuple

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ed25519

NAZELO_POSTURE_PROFILE = "tag:theaistep.com,2026:nazelo-posture/v1"
EAT_JWT_TYP = "eat+jwt"


def _b64u(b: bytes) -> str:
    return base64.urlsafe_b64encode(b).decode().rstrip("=")


def _unb64u(s: str) -> bytes:
    return base64.urlsafe_b64decode(s + "=" * (-len(s) % 4))


def _subject_digest(statement: dict, name: str) -> Optional[str]:
    for s in statement.get("subject", []):
        if s.get("name") == name:
            d = s.get("digest", {})
            return d.get("blake3") or next(iter(d.values()), None)
    return None


def posture_eat_claims(statement: dict, *, issued_at: int) -> dict:
    """Project an in-toto runtime-enforcement statement into an EAT claims set.

    ``issued_at`` is a Unix timestamp supplied by the caller (the builder does no
    clock read of its own). Pure — no signing, no I/O."""
    pred = statement.get("predicate", {}) or {}
    binding = pred.get("binding") or {}
    rc = pred.get("run_conditions") or {}
    assertions = pred.get("assertions", []) or []

    artifact = (_subject_digest(statement, "artifact")
                or binding.get("artifact_digest") or rc.get("artifact_digest"))
    policy = (_subject_digest(statement, "policy")
              or binding.get("policy_digest") or rc.get("policy_digest"))

    adversarial = None
    for a in assertions:
        if a.get("assertion_type") == "posture.adversarial":
            adversarial = {
                "assurance_class": a.get("assurance_class"),
                "enforcement_status": a.get("enforcement_status"),
                "completeness_scope": a.get("completeness_scope"),
            }
            break

    measurements = {k: v for k, v in {
        "artifact": artifact, "policy": policy,
        "config": rc.get("config_digest") or binding.get("config_digest"),
    }.items() if v}

    claims = {
        "eat_profile": NAZELO_POSTURE_PROFILE,
        "cti": pred.get("run_id"),
        "iat": int(issued_at),
        "ueid": artifact,
        "eat_nonce": pred.get("chain_head"),
        "measurements": measurements,
        "nazelo_posture": {
            "assurance": pred.get("assurance_ceiling"),
            "backend": binding.get("backend") or rc.get("backend"),
            "posture_profile": binding.get("posture_profile") or rc.get("posture_profile"),
            # setup privileges kept DISTINCT from the workload's, as in the posture
            "trust_perimeter": {
                "setup_capabilities": list(rc.get("setup_capabilities", []) or []),
                "egress_governed": rc.get("egress_governed"),
            },
            "adversarial": adversarial,
            "witness": pred.get("witness_status"),
            "workload": pred.get("workload_status"),
            # the link back to the authoritative evidence — never the evidence itself
            "evidence": {
                "chain_head": pred.get("chain_head"),
                "verify": "litatoli verify-chain --expected-head <chain_head>",
            },
            "assertions": {a.get("assertion_type"): a.get("assurance_class")
                           for a in assertions if a.get("assertion_type")},
        },
    }
    return claims


def _load_seed(signing_key: str) -> ed25519.Ed25519PrivateKey:
    """Accept a 32-byte Ed25519 seed as hex, or a path to the raw key file (the
    64-byte litatoli keypair file — seed is its first 32 bytes)."""
    import os

    if os.path.exists(signing_key):
        raw = open(signing_key, "rb").read()
    else:
        raw = bytes.fromhex(signing_key)
    return ed25519.Ed25519PrivateKey.from_private_bytes(raw[:32])


def encode_eat_jwt(claims: dict, signing_key: str) -> str:
    """Sign the claims as an EAT-as-JWT (compact JWS, EdDSA). ``signing_key`` is a
    hex seed or the path to the raw Ed25519 key file (same key as the chain)."""
    sk = _load_seed(signing_key)
    header = {"alg": "EdDSA", "typ": EAT_JWT_TYP}
    seg = (_b64u(json.dumps(header, separators=(",", ":")).encode()) + "."
           + _b64u(json.dumps(claims, separators=(",", ":"), sort_keys=True).encode()))
    sig = sk.sign(seg.encode())
    return seg + "." + _b64u(sig)


def public_key_hex(signing_key: str) -> str:
    """The Ed25519 public key (hex) for a signing seed/file — what a verifier pins."""
    pub = _load_seed(signing_key).public_key()
    return pub.public_bytes(serialization.Encoding.Raw,
                            serialization.PublicFormat.Raw).hex()


def decode_eat_jwt(token: str, verify_key_hex: str) -> dict:
    """Verify the EdDSA signature against the pinned key and return the claims.
    Raises ``ValueError`` (fail-closed) on any malformed or unverifiable token."""
    try:
        h_b64, c_b64, s_b64 = token.split(".")
    except ValueError as exc:
        raise ValueError("not a compact JWS (need three segments)") from exc
    header = json.loads(_unb64u(h_b64))
    if header.get("alg") != "EdDSA" or header.get("typ") != EAT_JWT_TYP:
        raise ValueError(f"unexpected EAT header {header!r}")
    pub = ed25519.Ed25519PublicKey.from_public_bytes(bytes.fromhex(verify_key_hex))
    try:
        pub.verify(_unb64u(s_b64), (h_b64 + "." + c_b64).encode())
    except InvalidSignature as exc:
        raise ValueError("EAT signature does not verify against the pinned key") from exc
    return json.loads(_unb64u(c_b64))


def verify_eat_against_statement(claims: dict, statement: dict) -> Tuple[bool, list]:
    """Cross-check a decoded EAT against the in-toto statement it projects: same
    run_id, artifact, assurance and chain head. Fail-closed — a mismatch is a
    problem, never a silent pass."""
    problems: list = []
    pred = statement.get("predicate", {}) or {}
    if claims.get("eat_profile") != NAZELO_POSTURE_PROFILE:
        problems.append(f"eat_profile is not {NAZELO_POSTURE_PROFILE}")
    if claims.get("cti") != pred.get("run_id"):
        problems.append("cti (run_id) does not match the statement")
    if claims.get("eat_nonce") != pred.get("chain_head"):
        problems.append("eat_nonce does not match the sealed chain head")
    art = _subject_digest(statement, "artifact")
    if art and claims.get("ueid") != art:
        problems.append("ueid does not match the attested artifact")
    np = claims.get("nazelo_posture") or {}
    if np.get("assurance") != pred.get("assurance_ceiling"):
        problems.append("nazelo_posture.assurance does not match the assurance_ceiling")
    return (not problems, problems)
