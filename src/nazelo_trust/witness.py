"""External witness — a replaceable trust anchor that co-signs a run's head
OUTSIDE the host, so a third party can bound WHEN the head existed without
trusting the producer. Without it, the ceiling is Enforced, never Attested
(EVIDENCE-CONTRACT §6). A witness says a head existed by a time; none of them
says it is the latest head of anything — no receipt here proves freshness.

The witness is an *interface*: a client, an auditor, or an Adzelmo-managed
service can each operate one; the relying party chooses its anchor. FileWitness
is a reference, self-hosted Ed25519 witness; a managed / HTTP / SCITT
transparency service implements the same :class:`Witness` Protocol.
"""

from __future__ import annotations

import base64
import hashlib
import json
import os
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Callable, List, Optional, Protocol, runtime_checkable

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, ed25519


@dataclass(frozen=True)
class HeadRecord:
    log_id: str
    sequence: int
    head: str  # blake3:<hex> — the chain head being witnessed
    run_id: str


@dataclass(frozen=True)
class Receipt:
    log_id: str
    sequence: int
    head: str
    observed_at: str  # ISO-8601 UTC — when the witness saw the head
    witness_id: str
    witness_pubkey: str  # ed25519 public key, hex
    sig: str  # ed25519 signature over the canonical bytes, hex

    def as_dict(self) -> dict:
        return {
            "log_id": self.log_id,
            "sequence": self.sequence,
            "head": self.head,
            "observed_at": self.observed_at,
            "witness_id": self.witness_id,
            "witness_pubkey": self.witness_pubkey,
            "sig": self.sig,
        }


#: Receipt kinds issued by a party other than the producer: a transparency
#: log, a SCITT service, a timestamp authority, a registry the customer runs.
#: A FileWitness receipt has no kind, and is not one of them.
INDEPENDENT_RECEIPT_KINDS = frozenset(
    {"transparency-log", "scitt", "rfc3161-tsa", "internal-ledger"})


def receipt_is_independent(receipt) -> bool:
    """Whether *receipt* comes from an independently operated witness."""
    return isinstance(receipt, dict) and receipt.get("kind") in INDEPENDENT_RECEIPT_KINDS


@runtime_checkable
class Witness(Protocol):
    witness_id: str
    #: ``True`` only for a witness operated by someone other than the
    #: producer. A witness that does not say so is taken as local.
    independent: bool

    def cosign(self, head: HeadRecord) -> Receipt:
        """Return a signed receipt vouching that ``head`` existed at the returned
        ``observed_at`` — produced outside the host being attested."""
        ...


def _canonical(log_id: str, sequence: int, head: str, observed_at: str, witness_id: str) -> bytes:
    return json.dumps(
        {
            "log_id": log_id,
            "sequence": sequence,
            "head": head,
            "observed_at": observed_at,
            "witness_id": witness_id,
        },
        sort_keys=True,
        separators=(",", ":"),
    ).encode()


class FileWitness:
    """Reference self-hosted Ed25519 witness. Persists a key at ``key_path``
    (0600). This is NOT a managed transparency service — that is the SCITT path
    behind this same interface — but it IS third-party verifiable: the receipt
    carries the pubkey and a signature anyone can check with :func:`verify_receipt`.
    """

    #: Its key sits on the producer's host: the receipt is a real signature,
    #: and no evidence of a party the producer does not control.
    independent = False

    def __init__(self, key_path: Path, witness_id: str = "file-witness"):
        self.witness_id = witness_id
        self._key = self._load_or_create(Path(key_path))

    @staticmethod
    def _load_or_create(key_path: Path) -> ed25519.Ed25519PrivateKey:
        """Read the key, or create it — 0600 from its first byte, never
        through a symlink.

        It was written with the umask's mode and chmodded afterwards, so for
        a moment a world-readable file held the secret; and both the write
        and the chmod followed a symlink planted at the path, writing the key
        wherever it pointed. Now the file is created exclusively, mode 0600,
        with O_NOFOLLOW, and read with O_NOFOLLOW too."""
        nofollow = getattr(os, "O_NOFOLLOW", 0)
        try:
            fd = os.open(key_path, os.O_RDONLY | nofollow)
        except FileNotFoundError:
            pass
        else:
            with os.fdopen(fd, "r") as fh:
                seed = bytes.fromhex(fh.read().strip())
            return ed25519.Ed25519PrivateKey.from_private_bytes(seed)
        key = ed25519.Ed25519PrivateKey.generate()
        key_path.parent.mkdir(parents=True, exist_ok=True)
        fd = os.open(key_path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | nofollow, 0o600)
        with os.fdopen(fd, "w") as fh:
            fh.write(key.private_bytes_raw().hex())
        return key

    @property
    def public_key_hex(self) -> str:
        return self._key.public_key().public_bytes_raw().hex()

    def cosign(self, head: HeadRecord) -> Receipt:
        observed_at = datetime.now(timezone.utc).isoformat()
        msg = _canonical(head.log_id, head.sequence, head.head, observed_at, self.witness_id)
        sig = self._key.sign(msg).hex()
        return Receipt(
            log_id=head.log_id,
            sequence=head.sequence,
            head=head.head,
            observed_at=observed_at,
            witness_id=self.witness_id,
            witness_pubkey=self.public_key_hex,
            sig=sig,
        )


def verify_receipt(
    receipt: Receipt,
    *,
    expected_head: str,
    expected_witness_pubkey: Optional[str] = None,
) -> bool:
    """Third-party check, no producer runtime needed: the receipt's signature is
    valid for its own fields AND it vouches for ``expected_head``. If
    ``expected_witness_pubkey`` is given, the receipt must be from that anchor."""
    if receipt.head != expected_head:
        return False
    if expected_witness_pubkey is not None and receipt.witness_pubkey != expected_witness_pubkey:
        return False
    try:
        pub = ed25519.Ed25519PublicKey.from_public_bytes(bytes.fromhex(receipt.witness_pubkey))
        msg = _canonical(
            receipt.log_id, receipt.sequence, receipt.head, receipt.observed_at, receipt.witness_id
        )
        pub.verify(bytes.fromhex(receipt.sig), msg)
        return True
    except Exception:
        return False


# ---------------------------------------------------------------------------
# Transparency-log witness — a genuinely INDEPENDENT anchor
# ---------------------------------------------------------------------------
#
# A FileWitness proves a signature, but the key is the producer's own — an
# auditor who does not trust the producer gains nothing. A transparency log
# (Rekor, or a SCITT Transparency Service) is operated by someone ELSE: it
# returns a receipt signed by ITS key vouching that a commitment was logged at a
# time it fixes, plus a Merkle inclusion proof that the entry is really in the
# log. That is what makes "Attested" credible to a relying party.
#
# The privacy rule, enforced by construction: we log a COMMITMENT (a hash of the
# run head), never the attestation content. The log — public or not — learns
# nothing about what ran or how; a party holding the original recomputes the hash
# and checks inclusion, a party holding only the log sees an opaque digest.


def _canonical_json(obj: dict) -> bytes:
    """Canonical JSON (sorted keys, no whitespace) — the encoding a transparency
    log signs over, so the signed bytes are reproducible by a third party."""
    return json.dumps(obj, sort_keys=True, separators=(",", ":")).encode()


def head_commitment(head: str) -> str:
    """The commitment we log for a run head: ``sha256:<hex>``. Only this leaves
    the machine — never the attestation content behind it.

    There is no disclosure knob HERE by design: a public transparency log (Rekor
    et al.) stores a digest by its own format (a ``hashedrekord`` IS a sha256),
    so content cannot leak to it whatever we do — and offering to publish content
    to a permanent, world-readable log would be irresponsible, not a feature. The
    customer's disclosure CHOICE lives where it is theirs to make: the OTLP export
    to their own SIEM (`nazelo_trust.otlp`, three levels) and the customer-
    controlled ledger (`HttpLedgerWitness`) they run themselves."""
    return "sha256:" + hashlib.sha256(head.encode()).hexdigest()


@dataclass(frozen=True)
class TransparencyReceipt:
    """A receipt from an independent transparency log. Carries everything a third
    party needs to verify — against the LOG's key, with no producer runtime —
    that a commitment was logged, when, and that it is really in the tree."""

    kind: str  # always "transparency-log"
    log_id: str            # the log's identity (e.g. its key id / fingerprint)
    log_index: int         # this entry's index in the log
    integrated_time: int   # unix seconds the log fixed for the entry
    logged_hash: str       # "sha256:<hex>" — the commitment that was logged
    body_b64: str          # canonical entry body the SET signs over (base64)
    set_b64: str           # Signed Entry Timestamp — the LOG's signature (base64)
    # The submitter/entry key echoed by the log (the hashedrekord's own key —
    # OURS, ephemeral), if the response carried one. Usually empty and always
    # INFORMATIONAL: it is NOT the log's key. Verification uses the log's key
    # (its SET-signing key), supplied to verify_transparency_receipt separately —
    # the relying party's trusted anchor, fetched via fetch_rekor_public_key.
    log_public_key_pem: str
    head: str              # the run head this receipt commits to
    witness_id: str
    observed_at: str       # ISO-8601 UTC, derived from integrated_time
    # {log_index, tree_size, root_hash, hashes[], checkpoint}: the checkpoint is
    # the log's signed note over (tree_size, root_hash) that anchors the proof.
    inclusion_proof: Optional[dict] = None

    def as_dict(self) -> dict:
        return {
            "kind": self.kind,
            "log_id": self.log_id,
            "log_index": self.log_index,
            "integrated_time": self.integrated_time,
            "logged_hash": self.logged_hash,
            "body_b64": self.body_b64,
            "set_b64": self.set_b64,
            "log_public_key_pem": self.log_public_key_pem,
            "head": self.head,
            "witness_id": self.witness_id,
            "observed_at": self.observed_at,
            "inclusion_proof": self.inclusion_proof,
        }


# A transport takes (url, request_body_dict) and returns the log's parsed JSON
# response. Injectable so the integration is provable offline (a stub log),
# without ever touching a network the caller did not choose.
Transport = Callable[[str, dict], dict]


def fetch_rekor_public_key(base_url: str) -> str:
    """Fetch a Rekor log's public key PEM — for a PRIVATE / self-hosted instance,
    this is the key the relying party trusts, retrieved from that instance (not
    the public log). Pass the result as ``log_public_key_pem`` to
    :func:`verify_transparency_receipt`."""
    import urllib.request

    with urllib.request.urlopen(  # noqa: S310 — caller-chosen URL
            base_url.rstrip("/") + "/api/v1/log/publicKey", timeout=15) as resp:
        return resp.read().decode()


def _urllib_transport(url: str, body: dict) -> dict:
    """Default transport: POST the entry to a real Rekor `log/entries` endpoint.

    Works against ANY Rekor instance — the public log, a staging log, or a
    customer's PRIVATE / self-hosted Rekor — the URL is all that changes. Only
    ever reached when a caller explicitly configures a `base_url`; the CLI
    default is the offline FileWitness."""
    import urllib.request

    data = _canonical_json(body)
    req = urllib.request.Request(
        url.rstrip("/") + "/api/v1/log/entries",
        data=data,
        headers={"Content-Type": "application/json", "Accept": "application/json"},
        method="POST",
    )
    with urllib.request.urlopen(req, timeout=30) as resp:  # noqa: S310 — caller-chosen URL
        return json.loads(resp.read())


class RekorWitness:
    """A :class:`Witness` backed by a Rekor-protocol transparency log.

    Logs only a COMMITMENT (the sha256 of the run head) as a `hashedrekord`, so
    no attestation content ever leaves the machine. Returns a
    :class:`TransparencyReceipt` verifiable against the LOG's key.

    ``transport`` is injectable: the default posts to ``base_url``; a test (or an
    air-gapped run) supplies a stub, so the integration is exercised end to end
    without any network."""

    independent = True

    def __init__(
        self,
        *,
        base_url: str = "",
        transport: Optional[Transport] = None,
        signer: Optional[ec.EllipticCurvePrivateKey] = None,
        witness_id: Optional[str] = None,
        log_public_key_pem: Optional[str] = None,
    ):
        self._base_url = base_url
        self._transport = transport or _urllib_transport
        self._log_public_key_pem = log_public_key_pem
        # An ephemeral key that signs the commitment so the entry is a well-formed
        # hashedrekord. It authenticates nothing about us — it exists only because
        # the entry format requires a signature over the logged hash. ECDSA-P256
        # (prehashed) is what Rekor's hashedrekord verifies against a bare digest.
        self._signer = signer or ec.generate_private_key(ec.SECP256R1())
        self.witness_id = witness_id or (f"rekor:{base_url}" if base_url else "rekor")

    def _entry_body(self, commitment_hex: str) -> dict:
        from cryptography.hazmat.primitives.asymmetric import utils as _asym_utils

        pub_pem = self._signer.public_key().public_bytes(
            serialization.Encoding.PEM,
            serialization.PublicFormat.SubjectPublicKeyInfo,
        ).decode()
        # Sign the digest itself (prehashed): Rekor verifies the hashedrekord
        # signature against the logged hash, never re-hashing content we do not send.
        sig = self._signer.sign(
            bytes.fromhex(commitment_hex),
            ec.ECDSA(_asym_utils.Prehashed(hashes.SHA256())),
        )
        return {
            "apiVersion": "0.0.1",
            "kind": "hashedrekord",
            "spec": {
                "data": {"hash": {"algorithm": "sha256", "value": commitment_hex}},
                "signature": {
                    "content": base64.b64encode(sig).decode(),
                    "publicKey": {"content": base64.b64encode(pub_pem.encode()).decode()},
                },
            },
        }

    def presented_key(self) -> str:
        """The log's key, as this log presents it: the one given at
        construction, else ``/api/v1/log/publicKey`` of ``base_url``. What the
        producer checks a receipt against before it claims the anchor; the
        relying party pins its own."""
        if self._log_public_key_pem:
            return self._log_public_key_pem
        return fetch_rekor_public_key(self._base_url)

    def cosign(self, head: HeadRecord) -> TransparencyReceipt:
        commitment = head_commitment(head.head)          # "sha256:<hex>"
        commitment_hex = commitment.split(":", 1)[1]
        body = self._entry_body(commitment_hex)
        resp = self._transport(self._base_url, body)
        return _receipt_from_rekor_response(resp, head=head.head,
                                            logged_hash=commitment,
                                            witness_id=self.witness_id)


def _receipt_from_rekor_response(
    resp: dict, *, head: str, logged_hash: str, witness_id: str
) -> TransparencyReceipt:
    """Parse a Rekor `log/entries` response into a TransparencyReceipt.

    Rekor returns ``{<uuid>: {body, logIndex, integratedTime, logID,
    verification: {signedEntryTimestamp, inclusionProof}}}``."""
    if not resp:
        raise ValueError("empty transparency-log response")
    entry = next(iter(resp.values()))
    verification = entry.get("verification", {}) or {}
    integrated_time = int(entry["integratedTime"])
    proof = verification.get("inclusionProof")
    inclusion = None
    if proof:
        inclusion = {
            "log_index": int(proof["logIndex"]),
            "tree_size": int(proof["treeSize"]),
            "root_hash": proof["rootHash"],
            "hashes": list(proof.get("hashes", [])),
            # The log's signed note over (tree size, root): what makes the
            # root above the LOG's, and not a number the response carried.
            "checkpoint": proof.get("checkpoint"),
        }
    return TransparencyReceipt(
        kind="transparency-log",
        log_id=str(entry["logID"]),
        log_index=int(entry["logIndex"]),
        integrated_time=integrated_time,
        logged_hash=logged_hash,
        body_b64=str(entry["body"]),
        set_b64=str(verification["signedEntryTimestamp"]),
        log_public_key_pem=str(entry.get("logPublicKeyPEM", "")),
        head=head,
        witness_id=witness_id,
        observed_at=datetime.fromtimestamp(integrated_time, tz=timezone.utc).isoformat(),
        inclusion_proof=inclusion,
    )


def _rfc6962_leaf_hash(entry_bytes: bytes) -> bytes:
    """RFC 6962 leaf hash: SHA256(0x00 || entry)."""
    return hashlib.sha256(b"\x00" + entry_bytes).digest()


def _rfc6962_node_hash(left: bytes, right: bytes) -> bytes:
    """RFC 6962 interior hash: SHA256(0x01 || left || right)."""
    return hashlib.sha256(b"\x01" + left + right).digest()


def _root_from_inclusion_proof(
    leaf_index: int, tree_size: int, leaf_hash: bytes, proof: List[bytes]
) -> bytes:
    """Recompute the Merkle root from an inclusion proof (RFC 6962 §2.1.1)."""
    if leaf_index >= tree_size:
        raise ValueError("leaf index outside tree")
    fn, sn = leaf_index, tree_size - 1
    r = leaf_hash
    for p in proof:
        if fn & 1 or fn == sn:
            r = _rfc6962_node_hash(p, r)
            if not (fn & 1):
                while fn != 0 and not (fn & 1):
                    fn >>= 1
                    sn >>= 1
        else:
            r = _rfc6962_node_hash(r, p)
        fn >>= 1
        sn >>= 1
    return r


def verify_transparency_receipt(
    receipt: TransparencyReceipt,
    *,
    expected_head: str,
    log_public_key_pem: str,
    require_inclusion: bool = True,
) -> bool:
    """Third-party check, no producer runtime: the receipt was issued by the log
    identified by ``log_public_key_pem`` (NOT by us), it commits to
    ``expected_head``, and — when a proof is present — the entry is in a tree
    whose root the log signed.

    **What it proves, and what it does not.** The Signed Entry Timestamp is the
    log's signature that it integrated this entry at ``integrated_time``: the
    head existed by then. The inclusion proof is checked against the log's
    signed checkpoint (tree size and root), so the entry is in the tree the log
    committed to at that size. Neither says the head is the LATEST one for this
    workload — a transparency log's index does not prove freshness, and nothing
    here claims it.

    The proof's ``log_index`` is the entry's index in the tree the checkpoint
    signs; the SET's ``log_index`` is the log's global index. On a single-tree
    log they are equal; on a sharded one (the public Rekor) the global index is
    offset by the earlier shards, so they are not compared for equality — the
    leaf, its index and the signed root are what bind the entry.

    Fail-closed: any mismatch, a bad signature, a log id that is not the
    digest of the pinned key, or a required-but-absent (or unanchored)
    inclusion proof returns ``False``. ``log_public_key_pem`` is the anchor the
    RELYING PARTY trusts — for real Rekor its published key, for a customer's own
    log their key."""
    # 1. The receipt must commit to the head we are verifying, and the time it
    #    states must be the one the log signed (integratedTime), not a field
    #    the producer could set to anything.
    if receipt.logged_hash != head_commitment(expected_head):
        return False
    try:
        if receipt.observed_at != datetime.fromtimestamp(
                int(receipt.integrated_time), tz=timezone.utc).isoformat():
            return False
    except (TypeError, ValueError, OverflowError, OSError):
        return False
    try:
        body_bytes = base64.b64decode(receipt.body_b64)
        body = json.loads(body_bytes)
        # 2. The signed body must carry OUR commitment — the SET (over the body)
        #    is then a signature over exactly this hash, nothing swapped in.
        logged_hex = receipt.logged_hash.split(":", 1)[1]
        if body["spec"]["data"]["hash"]["value"] != logged_hex:
            return False
        # 3. Verify the Signed Entry Timestamp against the LOG's key. A Rekor
        #    log id IS the SHA-256 of that key: a receipt naming another log
        #    ("evil") is not this log's, whatever else verifies.
        pub = serialization.load_pem_public_key(log_public_key_pem.encode())
        key_der = pub.public_bytes(serialization.Encoding.DER,
                                   serialization.PublicFormat.SubjectPublicKeyInfo)
        if receipt.log_id != hashlib.sha256(key_der).hexdigest():
            return False
        set_msg = _canonical_json({
            "body": receipt.body_b64,
            "integratedTime": receipt.integrated_time,
            "logID": receipt.log_id,
            "logIndex": receipt.log_index,
        })
        _verify_log_signature(pub, base64.b64decode(receipt.set_b64), set_msg)
    except (InvalidSignature, KeyError, ValueError, TypeError):
        return False

    # 4. Inclusion proof: the entry is in the tree the log SIGNED. The proof
    #    alone recomputes a root and compares it with the root_hash in the
    #    same response — which proves the response agrees with itself. The
    #    root has to be the one in the log's signed checkpoint.
    if receipt.inclusion_proof:
        try:
            ip = receipt.inclusion_proof
            leaf = _rfc6962_leaf_hash(body_bytes)
            root = _root_from_inclusion_proof(
                ip["log_index"], ip["tree_size"], leaf,
                [bytes.fromhex(h) for h in ip["hashes"]],
            )
            if root.hex() != ip["root_hash"]:
                return False
            signed = _verify_checkpoint(ip.get("checkpoint"), pub)
            if signed is None or signed != (ip["tree_size"], root):
                return False
        except (InvalidSignature, KeyError, ValueError, TypeError):
            return False
    elif require_inclusion:
        return False  # a proof was required but the log returned none

    return True


def _verify_checkpoint(checkpoint, pub):
    """``(tree_size, root)`` from a log checkpoint the log's key signed, or
    ``None``.

    A checkpoint is a signed note (the format Rekor and the Go sumdb share):
    ``<origin>\\n<tree size>\\n<base64 root>\\n[<other>\\n…]`` then a blank line,
    then ``— <name> <base64(key hint ‖ signature)>`` lines. The signature is
    over the note text up to and including its last newline. The four-byte
    key hint is skipped rather than matched — logs derive it differently, and
    the signature against the pinned key is what decides."""
    if not isinstance(checkpoint, str) or "\n\n" not in checkpoint:
        return None
    text, _, sig_block = checkpoint.partition("\n\n")
    note = (text + "\n").encode()
    lines = text.split("\n")
    if len(lines) < 3:
        return None
    size, root = int(lines[1]), base64.b64decode(lines[2], validate=True)
    for line in sig_block.splitlines():
        if not line.startswith("— "):
            continue
        try:
            raw = base64.b64decode(line.rsplit(" ", 1)[1], validate=True)
        except (ValueError, IndexError):
            continue
        try:
            _verify_log_signature(pub, raw[4:], note)
        except InvalidSignature:
            continue
        return size, root
    return None


def _verify_log_signature(pub, signature: bytes, message: bytes) -> None:
    """Verify a log's SET signature. Rekor signs ECDSA-P256-SHA256; a log using
    Ed25519 is also accepted. Raises on failure (fail-closed)."""
    if isinstance(pub, ec.EllipticCurvePublicKey):
        pub.verify(signature, message, ec.ECDSA(hashes.SHA256()))
    elif isinstance(pub, ed25519.Ed25519PublicKey):
        pub.verify(signature, message)
    else:
        raise ValueError("unsupported log key type")
