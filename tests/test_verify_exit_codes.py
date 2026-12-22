"""`litatoli verify-chain` must exit NON-ZERO whenever verification fails.

Codex flagged this as the load-bearing CI property: a verifier that prints
`overall_ok: false` but exits 0 would let a broken chain pass a pipeline. These
tests lock the exit code for every failure mode, on the committed sample chain —
no root, no keys (verification needs only the public key, which travels in the
chain).
"""
from __future__ import annotations

import json
import os
import shutil
import subprocess
from pathlib import Path

import pytest

_REPO = Path(__file__).resolve().parent.parent
_CHAIN = _REPO / "examples" / "conclusive" / "sample-chain.jsonl"


def _litatoli():
    return (
        os.environ.get("NAZELO_TRUST_LITATOLI_BINARY")
        or shutil.which("litatoli")
        or next((p for p in [
            "/workspace/_LITATOLI/litatoli/target/release/litatoli",
            "/workspace/_LITATOLI/litatoli/target/debug/litatoli",
        ] if Path(p).exists()), None)
    )


pytestmark = pytest.mark.skipif(
    not (_litatoli() and _CHAIN.exists()),
    reason="litatoli binary or sample chain absent",
)


def _entries():
    return [json.loads(l) for l in _CHAIN.read_text().splitlines() if l.strip()]


def _pubkey():
    return _entries()[0]["ed25519_pubkey"]


def _head():
    return _entries()[-1]["blake3_signature"]


def _verify(*args):
    return subprocess.run(
        [_litatoli(), "verify-chain", *args], capture_output=True, text=True
    ).returncode


def test_good_chain_pinned_and_head_exits_zero():
    assert _verify("--log-file", str(_CHAIN),
                   "--expected-pubkey", _pubkey(),
                   "--expected-head", _head()) == 0


def test_bad_head_exits_nonzero():
    assert _verify("--log-file", str(_CHAIN),
                   "--expected-pubkey", _pubkey(),
                   "--expected-head", "0" * 64) != 0


def test_bad_pubkey_exits_nonzero():
    assert _verify("--log-file", str(_CHAIN),
                   "--expected-pubkey", "1" * 64) != 0


def test_tampered_signature_exits_nonzero(tmp_path):
    entries = _entries()
    entries[3]["blake3_signature"] = "0" * len(entries[3]["blake3_signature"])
    p = tmp_path / "tampered.jsonl"
    p.write_text("\n".join(json.dumps(e) for e in entries) + "\n")
    assert _verify("--log-file", str(p), "--expected-pubkey", _pubkey()) != 0


def test_truncation_against_external_head_exits_nonzero(tmp_path):
    # Cut the last two entries; pin the TRUE head from a receipt taken at seal
    # time. A plain verify would pass (the remainder is consistent) — the
    # external head is what makes truncation detectable.
    entries = _entries()
    true_head = entries[-1]["blake3_signature"]
    p = tmp_path / "truncated.jsonl"
    p.write_text("\n".join(json.dumps(e) for e in entries[:-2]) + "\n")
    assert _verify("--log-file", str(p),
                   "--expected-pubkey", _pubkey(),
                   "--expected-head", true_head) != 0
