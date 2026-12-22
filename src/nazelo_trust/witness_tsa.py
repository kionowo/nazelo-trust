"""A witness backed by an RFC 3161 Time-Stamp Authority.

A TSA is a classic, widely-trusted anchor: you send the HASH of your data and it
returns a signed token vouching that the hash existed at a time it fixes. RFC
3161 is designed to timestamp a digest — the data itself never leaves — so the
privacy invariant holds by the protocol, not just by our discipline.

This gives no Merkle inclusion (a TSA is not a log), but an independent,
auditor-recognised "this existed at time T" signed by the TSA's key — orthogonal
to Rekor, and composable with it.

Targets RFC 3161 (Time-Stamp Protocol) with CMS tokens (RFC 5652). Requires the
``transparency`` extra (``asn1crypto``)."""

from __future__ import annotations

import hashlib
from dataclasses import dataclass
from typing import Callable, Optional

from .witness import HeadRecord

TsaTransport = Callable[[str, bytes], bytes]


def _require_asn1crypto():
    try:
        from asn1crypto import tsp  # noqa: F401
    except ImportError as e:  # pragma: no cover - clear failure, not a silent skip
        raise RuntimeError(
            "the TSA witness needs the 'transparency' extra: pip install "
            "nazelo-trust[transparency] (asn1crypto)"
        ) from e


@dataclass(frozen=True)
class TsaReceipt:
    kind: str  # always "rfc3161-tsa"
    token_b64: str          # the DER TimeStampToken (CMS), base64
    commitment: str         # "sha256:<hex>" that was timestamped
    observed_at: str        # ISO-8601, the TSA's genTime
    tsa_name: str           # signer cert subject (informational)
    head: str
    witness_id: str

    def as_dict(self) -> dict:
        return {
            "kind": self.kind,
            "token_b64": self.token_b64,
            "commitment": self.commitment,
            "observed_at": self.observed_at,
            "tsa_name": self.tsa_name,
            "head": self.head,
            "witness_id": self.witness_id,
        }


def _sha256_hex(s: str) -> str:
    return hashlib.sha256(s.encode()).hexdigest()


def _build_request(digest: bytes, *, nonce: int) -> bytes:
    from asn1crypto import algos, core, tsp

    req = tsp.TimeStampReq({
        "version": "v1",
        "message_imprint": tsp.MessageImprint({
            "hash_algorithm": algos.DigestAlgorithm({"algorithm": "sha256"}),
            "hashed_message": digest,
        }),
        "cert_req": True,          # ask the TSA to embed its signing cert
        "nonce": core.Integer(nonce),
    })
    return req.dump()


def _urllib_tsa_transport(url: str, der_request: bytes) -> bytes:
    import urllib.request

    req = urllib.request.Request(
        url,
        data=der_request,
        headers={"Content-Type": "application/timestamp-query",
                 "Accept": "application/timestamp-reply"},
        method="POST",
    )
    with urllib.request.urlopen(req, timeout=30) as resp:  # noqa: S310 — caller-chosen URL
        return resp.read()


class TsaWitness:
    """A :class:`Witness` backed by an RFC 3161 TSA at ``base_url``.

    ``nonce`` must vary per request (replay/interleave defence); since the runtime
    forbids random/time in some contexts, it is derived from the head +
    run_id."""

    independent = True

    def __init__(
        self,
        *,
        base_url: str = "",
        transport: Optional[TsaTransport] = None,
        witness_id: Optional[str] = None,
    ):
        _require_asn1crypto()
        self._base_url = base_url
        self._transport = transport or _urllib_tsa_transport
        self.witness_id = witness_id or (f"tsa:{base_url}" if base_url else "tsa")

    @staticmethod
    def _nonce(head: HeadRecord) -> int:
        """This request's nonce: distinct per head and run, so a token issued
        for another request carries another one."""
        return int.from_bytes(
            hashlib.sha256(f"{head.head}|{head.run_id}".encode()).digest()[:8], "big")

    def cosign(self, head: HeadRecord) -> TsaReceipt:
        from asn1crypto import tsp

        digest_hex = _sha256_hex(head.head)      # only the hash leaves
        digest = bytes.fromhex(digest_hex)
        nonce = self._nonce(head)
        der_resp = self._transport(self._base_url, _build_request(digest, nonce=nonce))

        resp = tsp.TimeStampResp.load(der_resp)
        status = resp["status"]["status"].native
        if status not in ("granted", "granted_with_mods"):
            raise ValueError(f"TSA refused the timestamp: status={status}")
        token = resp["time_stamp_token"]
        eci = token["content"]["encap_content_info"]
        if eci["content_type"].native != "tst_info":
            raise ValueError("the TSA's token does not carry a TSTInfo "
                             f"(content type {eci['content_type'].native})")
        tst_info = eci["content"].parsed
        # RFC 3161 §2.4.2: a nonce in the request MUST come back in the token.
        # One that does not is a token for another request — a replay.
        if tst_info["nonce"].native != nonce:
            raise ValueError("the TSA's token does not carry this request's nonce")

        tsa_name = ""
        certs = token["content"]["certificates"]
        if certs is not None and len(certs):
            tsa_name = certs[0].chosen["tbs_certificate"]["subject"].human_friendly

        import base64
        return TsaReceipt(
            kind="rfc3161-tsa",
            token_b64=base64.b64encode(token.dump()).decode(),
            commitment="sha256:" + digest_hex,
            observed_at=tst_info["gen_time"].native.isoformat(),
            tsa_name=tsa_name,
            head=head.head,
            witness_id=self.witness_id,
        )


def verify_tsa_receipt(
    receipt: TsaReceipt,
    *,
    expected_head: str,
    trusted_tsa_cert_pem: Optional[str] = None,
) -> bool:
    """Third-party check: the token timestamps ``sha256(expected_head)``, the
    TSA's CMS signature verifies, and — when ``trusted_tsa_cert_pem`` is given —
    the token was signed by exactly that TSA key. Fail-closed."""
    _require_asn1crypto()
    import base64

    from asn1crypto import cms
    from cryptography.exceptions import InvalidSignature
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import ec, padding
    from cryptography.x509 import load_der_x509_certificate

    # 1. The token must timestamp exactly our commitment.
    if receipt.commitment != "sha256:" + _sha256_hex(expected_head):
        return False

    try:
        token = cms.ContentInfo.load(base64.b64decode(receipt.token_b64))
        signed_data = token["content"]
        eci = signed_data["encap_content_info"]
        # The signed content must BE a TSTInfo (id-ct-TSTInfo): any other CMS
        # content signed by the same certificate is not a timestamp.
        if eci["content_type"].native != "tst_info":
            return False
        tst_info_bytes = eci["content"].parsed.dump()
        tst_info = eci["content"].parsed

        # 2. messageImprint inside the signed TSTInfo must equal our digest,
        #    hashed with SHA-256 as it was requested.
        if tst_info["message_imprint"]["hash_algorithm"]["algorithm"].native != "sha256":
            return False
        imprint = tst_info["message_imprint"]["hashed_message"].native
        if imprint != bytes.fromhex(_sha256_hex(expected_head)):
            return False
        # The time the receipt states is the time the TSA signed: observed_at
        # is not a field the producer may set to anything else.
        if receipt.observed_at != tst_info["gen_time"].native.isoformat():
            return False

        # 3. Recover the signer certificate embedded in the token.
        signer_info = signed_data["signer_infos"][0]
        certs = signed_data["certificates"]
        if certs is None or not len(certs):
            return False
        signer_cert_der = _match_signer_cert(certs, signer_info)
        if signer_cert_der is None:
            return False

        # 4. If the relying party pinned a TSA cert, require this to be it.
        if trusted_tsa_cert_pem is not None:
            trusted = load_der_x509_certificate(_pem_to_der(trusted_tsa_cert_pem))
            got = load_der_x509_certificate(signer_cert_der)
            if got.public_key().public_bytes(
                serialization.Encoding.DER,
                serialization.PublicFormat.SubjectPublicKeyInfo,
            ) != trusted.public_key().public_bytes(
                serialization.Encoding.DER,
                serialization.PublicFormat.SubjectPublicKeyInfo,
            ):
                return False

        # 5. Verify the CMS signature over the signed attributes, and that those
        #    attributes bind the TSTInfo we read (messageDigest). The digest and
        #    signature algorithms are READ from the token, not assumed — TSAs
        #    sign with SHA-256/384/512 and RSA or ECDSA.
        signed_attrs = signer_info["signed_attrs"]
        if signed_attrs is None or not len(signed_attrs):
            return False
        digest_name = signer_info["digest_algorithm"]["algorithm"].native
        hashlib_fn, crypto_hash = _hash_for(digest_name)
        md_attr = _find_attr(signed_attrs, "message_digest")
        if md_attr is None or md_attr != hashlib_fn(tst_info_bytes).digest():
            return False
        # The content type the TSA SIGNED, not only the one the envelope says.
        if _find_attr(signed_attrs, "content_type") != "tst_info":
            return False

        cert = load_der_x509_certificate(signer_cert_der)
        pub = cert.public_key()
        signed_attrs_der = signed_attrs.untag().dump()  # re-tag [0] IMPLICIT -> SET OF
        sig = signer_info["signature"].native
        sig_algo = signer_info["signature_algorithm"].signature_algo
        # For rsassa_pkcs1v15 the hash is NOT carried in the signature OID and
        # asn1crypto RAISES rather than returning None — the digest algorithm is
        # then the signing hash.
        try:
            sig_hash_name = signer_info["signature_algorithm"].hash_algo or digest_name
        except ValueError:
            sig_hash_name = digest_name
        _, sig_crypto_hash = _hash_for(sig_hash_name)
        if isinstance(pub, ec.EllipticCurvePublicKey):
            pub.verify(sig, signed_attrs_der, ec.ECDSA(sig_crypto_hash))
        elif sig_algo == "rsassa_pss":
            pub.verify(sig, signed_attrs_der,
                       padding.PSS(mgf=padding.MGF1(sig_crypto_hash),
                                   salt_length=padding.PSS.DIGEST_LENGTH),
                       sig_crypto_hash)
        else:  # rsassa_pkcs1v15
            pub.verify(sig, signed_attrs_der, padding.PKCS1v15(), sig_crypto_hash)
    except (InvalidSignature, ValueError, KeyError, TypeError):
        return False
    return True


def _hash_for(name: str):
    """(hashlib constructor, cryptography hash instance) for an algorithm name.

    No SHA-1: a signature over a SHA-1 digest of the signed attributes is one
    a chosen-prefix collision can carry onto other attributes, and a TSA still
    signing with it is not an anchor to rely on."""
    from cryptography.hazmat.primitives import hashes
    table = {
        "sha256": (hashlib.sha256, hashes.SHA256()),
        "sha384": (hashlib.sha384, hashes.SHA384()),
        "sha512": (hashlib.sha512, hashes.SHA512()),
    }
    if name not in table:
        raise ValueError(f"unsupported digest algorithm: {name}")
    return table[name]


def _match_signer_cert(certs, signer_info):
    """Return the DER of the certificate that matches the SignerInfo's sid."""
    sid = signer_info["sid"]
    for c in certs:
        cert = c.chosen
        tbs = cert["tbs_certificate"]
        if sid.name == "issuer_and_serial_number":
            if (tbs["issuer"].dump() == sid.chosen["issuer"].dump()
                    and tbs["serial_number"].native == sid.chosen["serial_number"].native):
                return cert.dump()
        else:  # subject_key_identifier
            for ext in tbs["extensions"]:
                if ext["extn_id"].native == "key_identifier" and \
                        ext["extn_value"].parsed.native == sid.chosen.native:
                    return cert.dump()
    # Single-cert tokens: fall back to the only cert present.
    if len(certs) == 1:
        return certs[0].chosen.dump()
    return None


def _find_attr(signed_attrs, name):
    for a in signed_attrs:
        if a["type"].native == name:
            return a["values"][0].native
    return None


def _pem_to_der(pem: str) -> bytes:
    import base64
    body = "".join(
        line for line in pem.strip().splitlines() if "-----" not in line)
    return base64.b64decode(body)
