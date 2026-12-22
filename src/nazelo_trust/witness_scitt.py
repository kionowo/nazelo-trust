"""A witness backed by a SCITT Transparency Service.

SCITT (Supply Chain Integrity, Transparency and Trust) is the IETF standards
track for exactly this notarization: an issuer registers a Signed Statement with
a Transparency Service, which returns a Receipt proving the statement is in its
append-only log. It is the anchor a regulated / supply-chain buyer will ask for.

Targets:
  - draft-ietf-scitt-architecture-22        (the architecture / roles)
  - draft-ietf-cose-merkle-tree-proofs-18   (the COSE Receipt + inclusion proof)

Wire format used, verbatim from cose-merkle-tree-proofs-18:
  - the Receipt is a COSE_Sign1 (CBOR tag 18) signed by the Transparency Service;
  - protected header label 395 = verifiable-data-structure, value 1 =
    "RFC9162_SHA256";
  - unprotected header label 396 = { -1: [ inclusion-proof ] } (verifiable data
    proofs → inclusion proofs);
  - inclusion-proof = bstr .cbor [ tree-size: uint, leaf-index: uint,
    inclusion-path: [ + bstr ] ];
  - leaf/node hashing is RFC 9162 §2.1 (= RFC 6962): SHA256(0x00 || entry) /
    SHA256(0x01 || left || right);
  - verification: apply the proof to the leaf → root, check it equals the
    COSE_Sign1 payload, then verify the COSE_Sign1 signature.

Only a COMMITMENT (sha256 of the head) is ever placed in the Signed Statement —
never attestation content. Requires the ``transparency`` extra (``cbor2``).

**Experimental.** Proven against a reference Transparency Service built to
these drafts, never against a deployed one. Registration follows SCRAPI both
ways it can answer (a Receipt at once, or a queued operation to poll), and a
Receipt's payload may be detached as the drafts specify. What a deployed
service hashes into its leaf, and how its key is published, vary between
implementations and draft revisions, so the run needs the service's key
pinned (``--witness-trusted-key``) and refuses the anchor — never the
other way round — when its Receipt does not verify."""

from __future__ import annotations

import base64
import hashlib
from collections.abc import Mapping
from dataclasses import dataclass
from typing import Callable, List, Optional

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.asymmetric.utils import (
    decode_dss_signature,
    encode_dss_signature,
)

from .witness import (
    HeadRecord,
    _rfc6962_leaf_hash,
    _root_from_inclusion_proof,
    head_commitment,
)

# COSE / SCITT constants (draft-ietf-cose-merkle-tree-proofs-18).
COSE_SIGN1_TAG = 18
HDR_ALG = 1
ALG_ES256 = -7
HDR_VDS = 395          # verifiable-data-structure
VDS_RFC9162_SHA256 = 1
HDR_VDP = 396          # verifiable-data-proofs
VDP_INCLUSION = -1     # inclusion-proof key inside the VDP map

ScittTransport = Callable[[str, bytes], bytes]


def _require_cbor2():
    try:
        import cbor2  # noqa: F401
    except ImportError as e:  # pragma: no cover - clear failure, not a silent skip
        raise RuntimeError(
            "the SCITT witness needs the 'transparency' extra: pip install "
            "nazelo-trust[transparency] (cbor2)"
        ) from e


@dataclass(frozen=True)
class ScittReceipt:
    kind: str  # always "scitt"
    receipt_b64: str            # the Transparency Service's COSE_Sign1 Receipt
    signed_statement_b64: str   # the registered Signed Statement (the leaf preimage)
    commitment: str             # "sha256:<hex>" carried in the Signed Statement
    head: str
    witness_id: str
    scitt_version: str = "draft-ietf-scitt-architecture-22"
    receipt_version: str = "draft-ietf-cose-merkle-tree-proofs-18"

    def as_dict(self) -> dict:
        return {
            "kind": self.kind,
            "receipt_b64": self.receipt_b64,
            "signed_statement_b64": self.signed_statement_b64,
            "commitment": self.commitment,
            "head": self.head,
            "witness_id": self.witness_id,
            "scitt_version": self.scitt_version,
            "receipt_version": self.receipt_version,
        }


def _cose_sign1(protected: dict, unprotected: dict, payload: bytes,
                key: ec.EllipticCurvePrivateKey) -> bytes:
    """Build a COSE_Sign1 (tag 18) with an ES256 signature over the payload."""
    import cbor2

    protected_bytes = cbor2.dumps(protected) if protected else b""
    sig_structure = ["Signature1", protected_bytes, b"", payload]
    der = key.sign(cbor2.dumps(sig_structure), ec.ECDSA(hashes.SHA256()))
    r, s = decode_dss_signature(der)
    raw = r.to_bytes(32, "big") + s.to_bytes(32, "big")   # COSE uses fixed-width r||s
    return cbor2.dumps(cbor2.CBORTag(COSE_SIGN1_TAG,
                                     [protected_bytes, unprotected, payload, raw]))


def _cose_parts(cose_bytes: bytes):
    """``(protected_bytes, unprotected, payload, signature)`` of a COSE_Sign1,
    nothing verified yet."""
    import cbor2

    tag = cbor2.loads(cose_bytes)
    arr = tag.value if isinstance(tag, cbor2.CBORTag) else tag
    protected_bytes, unprotected, payload, raw = arr
    return protected_bytes, unprotected, payload, raw


def _cose_verify(cose_bytes: bytes, pub: ec.EllipticCurvePublicKey,
                 detached_payload: Optional[bytes] = None):
    """Verify a COSE_Sign1 ES256 signature; return (protected_map, unprotected,
    payload). Raises InvalidSignature on failure.

    A Receipt as draft-ietf-cose-merkle-tree-proofs specifies it has a DETACHED
    payload (nil): the verifier recomputes the root from the inclusion proof
    and checks the signature over THAT. *detached_payload* is that root; an
    attached payload must equal it when both are present."""
    import cbor2

    protected_bytes, unprotected, payload, raw = _cose_parts(cose_bytes)
    if payload is None:
        if detached_payload is None:
            raise InvalidSignature("detached COSE payload and nothing to verify it over")
        payload = detached_payload
    elif detached_payload is not None and payload != detached_payload:
        raise InvalidSignature("the attached COSE payload is not the recomputed root")
    sig_structure = ["Signature1", protected_bytes, b"", payload]
    if len(raw) != 64:
        raise InvalidSignature("unexpected COSE signature width")
    der = encode_dss_signature(int.from_bytes(raw[:32], "big"),
                               int.from_bytes(raw[32:], "big"))
    pub.verify(der, cbor2.dumps(sig_structure), ec.ECDSA(hashes.SHA256()))
    protected = cbor2.loads(protected_bytes) if protected_bytes else {}
    return protected, unprotected, payload


def _is_cose(headers, body: bytes) -> bool:
    """Whether an HTTP answer is a COSE document (a Receipt), not a status."""
    import cbor2

    if "cose" in str(headers.get("Content-Type", "")).lower():
        return True
    try:
        doc = cbor2.loads(body)
    except Exception:  # noqa: BLE001 — not CBOR is not COSE
        return False
    return isinstance(doc, cbor2.CBORTag) and doc.tag == COSE_SIGN1_TAG


def _cbor_map(body: bytes) -> dict:
    """An operation status document, which SCRAPI encodes as a CBOR map."""
    import cbor2

    try:
        doc = cbor2.loads(body)
    except Exception as exc:  # noqa: BLE001
        raise ValueError(f"the SCITT service answered neither a Receipt nor a status: {exc}")
    if not isinstance(doc, Mapping):
        raise ValueError("the SCITT service answered neither a Receipt nor a status")
    return {str(k): v for k, v in doc.items()}


def build_signed_statement(commitment_digest: bytes,
                           issuer_key: ec.EllipticCurvePrivateKey) -> bytes:
    """A minimal SCITT Signed Statement: a COSE_Sign1 whose payload is the
    commitment digest. The issuer key is ephemeral — it authenticates nothing
    about us; SCITT just requires the statement to be signed."""
    return _cose_sign1({HDR_ALG: ALG_ES256}, {}, commitment_digest, issuer_key)


class ScittWitness:
    """A :class:`Witness` backed by a SCITT Transparency Service at ``base_url``.

    ``transport(url, signed_statement_bytes) -> receipt_bytes`` is injectable so
    the integration is provable offline against a reference TS."""

    independent = True

    def __init__(
        self,
        *,
        base_url: str = "",
        transport: Optional[ScittTransport] = None,
        issuer_key: Optional[ec.EllipticCurvePrivateKey] = None,
        witness_id: Optional[str] = None,
    ):
        _require_cbor2()
        self._base_url = base_url
        self._transport = transport
        if transport is None:
            self._transport = self._http_transport
        self._issuer = issuer_key or ec.generate_private_key(ec.SECP256R1())
        self.witness_id = witness_id or (f"scitt:{base_url}" if base_url else "scitt")

    #: How long to wait for an asynchronous registration, in polls and seconds.
    poll_attempts = 30
    poll_interval_s = 1.0

    def _http_transport(self, url: str, signed_statement: bytes) -> bytes:
        """Register the signed statement (SCRAPI ``POST /entries``) and return
        the Receipt.

        A service may register synchronously (``201``, the Receipt in the
        body) or asynchronously (``202`` or ``303`` with a ``Location`` to
        poll, which answers ``202`` while running, then the Receipt — or an
        operation status naming the entry to fetch it from). The registration
        used to be read as synchronous only, so a service that queues got its
        status document taken for a Receipt, which then failed to verify with
        no word on why. Anything else is an error, never a receipt."""
        import time
        import urllib.parse
        import urllib.request

        def fetch(request):
            with urllib.request.urlopen(request, timeout=30) as resp:  # noqa: S310
                return resp.status, resp.headers, resp.read()

        location = None
        status, headers, body = fetch(urllib.request.Request(
            url.rstrip("/") + "/entries", data=signed_statement,
            headers={"Content-Type": "application/cose", "Accept": "application/cose"},
            method="POST"))
        for _ in range(self.poll_attempts + 1):
            if status in (200, 201) and _is_cose(headers, body):
                return body
            if status in (200, 201):
                # An operation status: CBOR {status, entryID}. Running: poll the
                # same place again; succeeded: fetch the entry's Receipt.
                op = _cbor_map(body)
                state = str(op.get("status", "")).lower()
                entry = op.get("entryID") or op.get("entry_id")
                if state == "failed":
                    raise ValueError(f"the SCITT service refused the statement: {op}")
                if state == "succeeded" and entry:
                    location = f"{url.rstrip('/')}/entries/{entry}"
                elif state != "running":
                    raise ValueError(f"the SCITT service answered an unknown status {op}")
            elif status == 202:
                location = headers.get("Location") or location
            else:
                raise ValueError(f"the SCITT service answered HTTP {status} without a receipt")
            if not location:
                raise ValueError("the SCITT service queued the statement and named "
                                 "nowhere to poll")
            location = urllib.parse.urljoin(url.rstrip("/") + "/", location)
            time.sleep(self.poll_interval_s)
            status, headers, body = fetch(urllib.request.Request(
                location, headers={"Accept": "application/cose"}))
        raise TimeoutError("the SCITT service did not finish registering the statement "
                           f"within {self.poll_attempts} polls")

    def cosign(self, head: HeadRecord) -> ScittReceipt:
        commitment = head_commitment(head.head)          # "sha256:<hex>"
        digest = bytes.fromhex(commitment.split(":", 1)[1])
        signed_statement = build_signed_statement(digest, self._issuer)
        receipt = self._transport(self._base_url, signed_statement)
        return ScittReceipt(
            kind="scitt",
            receipt_b64=base64.b64encode(receipt).decode(),
            signed_statement_b64=base64.b64encode(signed_statement).decode(),
            commitment=commitment,
            head=head.head,
            witness_id=self.witness_id,
        )


def verify_scitt_receipt(
    receipt: ScittReceipt,
    *,
    expected_head: str,
    ts_public_key_pem: str,
) -> bool:
    """Third-party check against the Transparency Service's key (not ours): the
    Signed Statement commits to ``expected_head``, the inclusion proof applied to
    its leaf yields the root the Receipt signs, and the Receipt's COSE_Sign1
    signature verifies. Fail-closed."""
    _require_cbor2()
    import cbor2

    # 1. The registered Signed Statement must commit to our head.
    if receipt.commitment != head_commitment(expected_head):
        return False
    try:
        signed_statement = base64.b64decode(receipt.signed_statement_b64)
        ss = cbor2.loads(signed_statement)
        ss_arr = ss.value if isinstance(ss, cbor2.CBORTag) else ss
        ss_payload = ss_arr[2]
        if ss_payload != bytes.fromhex(head_commitment(expected_head).split(":", 1)[1]):
            return False

        pub = serialization.load_pem_public_key(ts_public_key_pem.encode())
        if not isinstance(pub, ec.EllipticCurvePublicKey):
            return False
        cose = base64.b64decode(receipt.receipt_b64)

        # 2. The Receipt carries an inclusion proof (unprotected header, so
        #    not trusted yet): apply it to the leaf to get the root.
        _p, unprotected, _payload, _sig = _cose_parts(cose)
        # cbor2 decodes a map inside a tag as a frozendict: a Mapping, not a dict.
        vdp = unprotected.get(HDR_VDP) if isinstance(unprotected, Mapping) else None
        if not vdp or VDP_INCLUSION not in vdp:
            return False
        proofs = vdp[VDP_INCLUSION]
        if not proofs:
            return False
        tree_size, leaf_index, path = cbor2.loads(proofs[0])
        path = [bytes(h) for h in path]
        leaf = _rfc6962_leaf_hash(signed_statement)
        root = _root_from_inclusion_proof(leaf_index, tree_size, leaf, path)

        # 3. The Transparency Service signed THAT root: the signature is
        #    verified over the recomputed root (detached payload), or over an
        #    attached payload that must be it. A tampered path gives another
        #    root, and the signature no longer verifies.
        protected, _u, _r = _cose_verify(cose, pub, detached_payload=root)

        # 4. The Receipt must declare RFC9162_SHA256, in the signed header.
        if protected.get(HDR_VDS) != VDS_RFC9162_SHA256:
            return False
    except (InvalidSignature, ValueError, KeyError, TypeError, IndexError):
        return False
    return True
