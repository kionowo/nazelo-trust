"""The small holes the audit found in the witnesses (its P3s).

- A Rekor receipt's ``observed_at`` was never compared with the
  ``integratedTime`` the log signed (the TSA's ones are in test_tsa_witness).
- FileWitness wrote its key with the umask's mode, chmodded it afterwards,
  and followed a symlink planted at the path for both.
- ``--ledger-url`` promised to send only a hash, and sent the run id too.
"""
from __future__ import annotations

import os
import stat

import pytest

from nazelo_trust.witness import (FileWitness, HeadRecord, RekorWitness,
                                  TransparencyReceipt, verify_transparency_receipt)
from nazelo_trust.witness_ledger import HttpLedgerWitness

from test_transparency_witness import FakeRekorLog
from witnesses import FakeLedger


def test_a_rekor_receipt_states_the_time_the_log_signed():
    log = FakeRekorLog()
    r = RekorWitness(base_url="x", transport=log.submit).cosign(
        HeadRecord(log_id="l", sequence=0, head="blake3:h", run_id="r"))
    assert verify_transparency_receipt(r, expected_head="blake3:h",
                                       log_public_key_pem=log.public_key_pem)
    moved = TransparencyReceipt(**{**r.as_dict(),
                                   "observed_at": "2030-01-01T00:00:00+00:00"})
    assert not verify_transparency_receipt(moved, expected_head="blake3:h",
                                           log_public_key_pem=log.public_key_pem)


def test_the_file_witness_key_is_created_0600(tmp_path):
    old = os.umask(0o022)
    try:
        FileWitness(tmp_path / "keys" / "w.key")
    finally:
        os.umask(old)
    assert stat.S_IMODE((tmp_path / "keys" / "w.key").stat().st_mode) == 0o600


def test_the_file_witness_never_writes_through_a_symlink(tmp_path):
    target = tmp_path / "elsewhere"
    link = tmp_path / "w.key"
    link.symlink_to(target)
    with pytest.raises(OSError):
        FileWitness(link)
    assert not target.exists()


def test_the_file_witness_never_reads_through_a_symlink(tmp_path):
    real = tmp_path / "real.key"
    FileWitness(real)
    link = tmp_path / "w.key"
    link.symlink_to(real)
    with pytest.raises(OSError):
        FileWitness(link)


def test_the_file_witness_reads_back_its_own_key(tmp_path):
    a = FileWitness(tmp_path / "w.key")
    b = FileWitness(tmp_path / "w.key")
    assert a.public_key_hex == b.public_key_hex


def test_the_ledger_receives_the_hash_and_nothing_else():
    ledger = FakeLedger()
    sent = {}

    def spy(url, body):
        sent.update(body)
        return ledger.submit(url, body)

    HttpLedgerWitness(base_url="https://ledger.example", transport=spy).cosign(
        HeadRecord(log_id="l", sequence=0, head="blake3:h", run_id="RUN-SECRET-NAME"))
    assert set(sent) == {"commitment"}
    assert "RUN-SECRET-NAME" not in repr(sent)
