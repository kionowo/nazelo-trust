"""The committed sample chain is what the website shows. It must not go stale.

nazelo.dev prints this chain's entries line by line and invites the reader to
download it and check them. Two things can silently break that:

* the evidence SHAPE moves and the sample keeps the old one — which happened.
  The drop record grew family/protocol/port/reason, and the page went on
  describing the pre-v2 shape for six days because the sample was never
  re-recorded;
* the head receipt beside it drifts from the chain, and the published verify
  command then fails for every visitor who runs it.

Re-record with ``examples/conclusive/run.sh --publish`` (needs root and the
litatoli keys). These tests need neither: they read the committed files.
"""
from __future__ import annotations

import json
from pathlib import Path

import pytest

_HERE = Path(__file__).resolve().parent.parent / "examples" / "conclusive"
_CHAIN = _HERE / "sample-chain.jsonl"
_HEAD = _HERE / "sample-chain.head"

pytestmark = pytest.mark.skipif(not _CHAIN.exists(), reason="no sample chain")


def _entries():
    return [json.loads(l) for l in _CHAIN.read_text().splitlines() if l.strip()]


def _stdout_details(command: str):
    """The `details` block of the entry whose command ends with `command`."""
    for e in _entries():
        p = e["payload"]
        if str(p.get("command", "")).endswith(command):
            return json.loads(p["stdout"])["details"]
    return None


def test_the_head_receipt_matches_the_chain():
    """The published verify command pins this head. Drift breaks it for everyone."""
    assert _HEAD.exists(), "sample-chain.head is missing — the chain alone is not checkable"
    assert _HEAD.read_text().strip() == _entries()[-1]["blake3_signature"]


def test_every_entry_is_signed():
    assert all(e.get("ed25519_pubkey") for e in _entries())


def test_the_chain_is_the_committed_permit_sealed_with_the_committed_key():
    """A chain recorded from a permit that is no longer in the repository shows a
    reader a digest they cannot reproduce — and nothing used to say so. The two
    ways it drifts are re-signing the permit and signing the chain with another
    key, and both happened at once when the examples moved to a published key.
    """
    import yaml

    permit = yaml.safe_load((_HERE / "permit.signed.yaml").read_text())
    declared = permit["policy_identity"]["permit_digest"]
    decisions = [e for e in _entries()
                 if e["payload"].get("permit_digest")]
    assert decisions, "no PimaTika decision in the sample to check"
    assert {e["payload"]["permit_digest"] for e in decisions} == {declared}

    pubkey = (_HERE / "keys" / "example-ed25519.pub").read_text().strip()
    assert {e["ed25519_pubkey"] for e in _entries()} == {pubkey}
    assert (_HERE / "sample-chain.pubkey").read_text().strip() == pubkey


def test_the_drop_record_carries_the_current_shape():
    """family / proto / dport / reason — what the page claims a drop names.

    A sample predating the v2 drop key has `dst_ip` and `dropped_packets` only,
    and the page's claim is then unsupported by the very chain it links to.
    """
    details = _stdout_details("sandbox.network.blocked")
    assert details is not None, "no sandbox.network.blocked entry in the sample"
    assert details["drops"], "the sample records no drop at all"
    for drop in details["drops"]:
        assert {"family", "proto", "dport", "reason"} <= set(drop), drop


def test_both_address_families_are_represented():
    """The page says 'IPv4 and IPv6 alike'. The linked chain has to show both."""
    families = {d["family"] for d in _stdout_details("sandbox.network.blocked")["drops"]}
    assert families == {"ipv4", "ipv6"}, families


def test_the_allowed_volume_is_sealed_and_keyed_by_address():
    """Seq 7 on the page. Keyed by IP — the page must not name a host the seal
    does not carry, which is why it prints the address."""
    details = _stdout_details("sandbox.egress.allowed")
    assert details is not None, "no sandbox.egress.allowed entry — the sample predates it"
    assert details["volumes"], "the entry carries no volume"
    for vol in details["volumes"]:
        assert {"dst", "bytes"} <= set(vol), vol
        assert isinstance(vol["bytes"], int) and vol["bytes"] > 0


def test_the_drop_evidence_is_marked_complete():
    """A sample whose evidence was unreadable would illustrate the wrong thing:
    the page shows counts, so the chain behind it must be the complete case."""
    assert _stdout_details("sandbox.network.blocked")["block_evidence_available"] is True
