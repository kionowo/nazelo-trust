"""`nazelo-trust verify` — the relying party's command. It must exit non-zero on
any problem (the load-bearing CI property) and PROVE an 'attested' ceiling by
re-verifying the embedded receipt against a pinned key."""

from __future__ import annotations

import json
import tempfile
from pathlib import Path

from click.testing import CliRunner

from nazelo_trust.cli import main
from nazelo_trust.evidence import (
    Assertion, CertificationSubject, EnforcementStatus, ObservationMode,
    SourceIdentity, Subject, WitnessStatus, validate,
)
from nazelo_trust.intoto import runtime_enforcement_statement, statement_binding
from nazelo_trust.witness import FileWitness, HeadRecord
from proofs import passed_suite, proof_assertions
from witnesses import RemoteWitness

_CERT = CertificationSubject(artifact_digest="blake3:aaa", policy_digest="blake3:pol",
                             posture_profile="mv", backend="microvm")


def _key_path():
    return Path(tempfile.mkdtemp()) / "w.key"


def _write(stmt) -> str:
    p = Path(tempfile.mkdtemp()) / "att.json"
    p.write_text(json.dumps(stmt))
    return str(p)


def _posture():
    return validate(Assertion(
        assertion_type="posture.isolation", version=1,
        subject=Subject(run_id="r", artifact_digest="blake3:aaa"),
        source_identity=SourceIdentity(component="nazelo"),
        observation_mode=ObservationMode.ENFORCED, completeness_scope="posture",
        enforcement_status=EnforcementStatus.ENFORCED,
        witness_status=WitnessStatus.external("a")), posture_present=True)


def _enforced_statement():
    egress = validate(Assertion(
        assertion_type="egress.enforced", version=1,
        subject=Subject(run_id="r", artifact_digest="blake3:aaa"),
        source_identity=SourceIdentity(component="nazelo"),
        observation_mode=ObservationMode.ENFORCED, completeness_scope="egress",
        enforcement_status=EnforcementStatus.ENFORCED))
    return runtime_enforcement_statement(
        run_id="r", assertions=[egress], assurance_ceiling="enforced",
        witness_status="local-pin", certification=None, chain_head="blake3:h")


def _attested_statement(wit):
    st = runtime_enforcement_statement(
        run_id="r", assertions=[_posture(), *proof_assertions("r", "blake3:aaa")],
        assurance_ceiling="attested",
        witness_status="external:a", certification=_CERT, chain_head="blake3:head",
        witness_receipt=None,
        run_conditions={"artifact_digest": "blake3:aaa", "policy_digest": "blake3:pol",
                        "posture_profile": "mv", "backend": "microvm"},
        workload_status="verified", adversarial=passed_suite("r"))
    r = wit.cosign(HeadRecord(log_id="l", sequence=0,
                              head=statement_binding(st), run_id="r"))
    st["predicate"]["witness_receipt"] = r.as_dict()
    return st


def _run(*args):
    return CliRunner().invoke(main, ["verify", *args])


def test_enforced_statement_verifies_without_a_key():
    res = _run(_write(_enforced_statement()))
    assert res.exit_code == 0, res.output


def test_attested_without_a_key_is_refused_nonzero():
    wit = RemoteWitness(witness_id="a")
    res = _run(_write(_attested_statement(wit)))
    assert res.exit_code != 0
    assert "no trusted witness key" in res.output


def test_attested_with_a_wrong_key_is_refused_nonzero():
    wit = RemoteWitness(witness_id="a")
    other = RemoteWitness(witness_id="b")
    res = _run(_write(_attested_statement(wit)),
               "--trusted-witness-key", other.trusted_key)
    assert res.exit_code != 0
    assert "does not verify" in res.output


def test_attested_with_the_pinned_key_verifies():
    wit = RemoteWitness(witness_id="a")
    res = _run(_write(_attested_statement(wit)),
               "--trusted-witness-key", wit.trusted_key)  # inline
    assert res.exit_code == 0, res.output
    assert "attested" in res.output


def test_pinned_key_can_be_a_file_path():
    wit = RemoteWitness(witness_id="a")
    keyfile = Path(tempfile.mkdtemp()) / "pinned.pem"
    keyfile.write_text(wit.trusted_key)
    res = _run(_write(_attested_statement(wit)),
               "--trusted-witness-key", str(keyfile))
    assert res.exit_code == 0, res.output


def test_a_local_file_witness_does_not_verify_as_attested():
    """Its signature is real and its key is pinned; the key is the producer's
    own, so the receipt is not an external witness."""
    wit = FileWitness(_key_path(), witness_id="a")
    res = _run(_write(_attested_statement(wit)),
               "--trusted-witness-key", wit.public_key_hex)
    assert res.exit_code != 0
    assert "local witness receipt" in res.output


def test_json_verdict_shape():
    res = _run(_write(_enforced_statement()), "--json")
    assert res.exit_code == 0
    out = json.loads(res.output)
    assert out["ok"] is True and out["ceiling"] == "enforced"


def test_an_over_claimed_ceiling_is_refused():
    # ceiling 'attested' but no receipt at all -> refused, non-zero.
    st = runtime_enforcement_statement(
        run_id="r", assertions=[_posture()], assurance_ceiling="attested",
        witness_status="external:a", certification=_CERT, chain_head="blake3:h")
    res = _run(_write(st), "--trusted-witness-key", "deadbeef")
    assert res.exit_code != 0
    assert "no proof" in res.output or "receipt" in res.output


# --- DSSE signature check -----------------------------------------------------


def _dsse_envelope(statement_obj, signing_key):
    import base64
    payload = json.dumps(statement_obj).encode()
    ptype = b"application/vnd.in-toto+json"
    pae = (b"DSSEv1 " + str(len(ptype)).encode() + b" " + ptype + b" "
           + str(len(payload)).encode() + b" " + payload)
    sig = signing_key.sign(pae)
    return {"payloadType": ptype.decode(),
            "payload": base64.b64encode(payload).decode(),
            "signatures": [{"sig": base64.b64encode(sig).decode()}]}


def test_dsse_verifies_against_the_pinned_producer_key(tmp_path):
    from cryptography.hazmat.primitives.asymmetric import ed25519
    from nazelo_trust.cli import _verify_dsse

    key = ed25519.Ed25519PrivateKey.generate()
    stmt = _enforced_statement()
    env = tmp_path / "att.dsse"
    env.write_text(json.dumps(_dsse_envelope(stmt, key)))
    pub = key.public_key().public_bytes_raw().hex()
    ok, _ = _verify_dsse(str(env), stmt, pub)
    assert ok


def test_dsse_rejects_a_foreign_key_and_a_swapped_payload(tmp_path):
    from cryptography.hazmat.primitives.asymmetric import ed25519
    from nazelo_trust.cli import _verify_dsse

    key = ed25519.Ed25519PrivateKey.generate()
    stmt = _enforced_statement()
    env = tmp_path / "att.dsse"
    env.write_text(json.dumps(_dsse_envelope(stmt, key)))
    # Wrong producer key -> refused.
    other = ed25519.Ed25519PrivateKey.generate().public_key().public_bytes_raw().hex()
    assert not _verify_dsse(str(env), stmt, other)[0]
    # The envelope signs a DIFFERENT statement than the one under evaluation.
    assert not _verify_dsse(str(env), _attested_statement(
        FileWitness(_key_path(), witness_id="a")),
        key.public_key().public_bytes_raw().hex())[0]


def test_dsse_flag_without_producer_key_is_refused():
    res = _run(_write(_enforced_statement()), "--dsse", "/nonexistent.dsse")
    assert res.exit_code != 0
    assert "no --producer-key" in res.output


def _producer_pub():
    from cryptography.hazmat.primitives import serialization
    from cryptography.hazmat.primitives.asymmetric import ed25519

    return ed25519.Ed25519PrivateKey.generate().public_key().public_bytes(
        serialization.Encoding.Raw, serialization.PublicFormat.Raw).hex()


def test_a_pinned_producer_key_with_no_implicit_envelope_fails():
    """No <statement>.dsse beside the statement: the key pinned to verify it
    verified nothing, and the verdict must not read as a pass."""
    path = _write(_enforced_statement())
    assert not Path(path + ".dsse").exists()
    res = _run(path, "--producer-key", _producer_pub(), "--json")
    assert res.exit_code != 0, res.output
    verdict = json.loads(res.output)
    assert verdict["checks"]["dsse"] is False
    assert any("no DSSE envelope" in p for p in verdict["problems"])


def test_an_explicit_envelope_that_does_not_exist_fails():
    res = _run(_write(_enforced_statement()), "--dsse", "/nonexistent.dsse",
               "--producer-key", _producer_pub(), "--json")
    assert res.exit_code != 0, res.output
    verdict = json.loads(res.output)
    assert verdict["checks"]["dsse"] is False
    assert any("/nonexistent.dsse" in p for p in verdict["problems"])


# --- sealed-chain + head cross-check ------------------------------------------


def test_chain_head_mismatch_is_caught(monkeypatch, tmp_path):
    # The attestation's chain_head must equal the sealed chain's real head.
    from nazelo_trust import cli
    import subprocess

    # A fake litatoli that reports a valid chain, both entries verified.
    class _P:
        stdout = json.dumps({"overall_ok": True, "specs": [
            {"id": "verify-chain:1", "ok": True}, {"id": "verify-chain:2", "ok": True}]})
    monkeypatch.setattr(subprocess, "run", lambda *a, **k: _P())
    monkeypatch.setattr(cli, "_resolve_litatoli_binary",
                        lambda _b: "/fake/litatoli", raising=False)
    # Patch the resolver where _verify_chain_and_head imports it.
    import nazelo_trust.run as run_mod
    monkeypatch.setattr(run_mod, "_resolve_litatoli_binary", lambda _b: "/fake/litatoli")

    log = tmp_path / "chain.jsonl"
    log.write_text(
        json.dumps({"seq": 1, "blake3_signature": "blake3:FIRST",
                    "payload": {"run_id": "r"}}) + "\n"
        + json.dumps({"seq": 2, "blake3_signature": "blake3:REALHEAD",
                      "payload": {"run_id": "r"}}) + "\n")

    span = {"first_seq": 1, "first_entry": "blake3:FIRST", "last_seq": 2}
    stmt_match = {"predicate": {"run_id": "r", "chain_head": "blake3:REALHEAD",
                                "chain_span": span}}
    stmt_lie = {"predicate": {"run_id": "r", "chain_head": "blake3:0000",
                              "chain_span": span}}
    assert cli._verify_chain_and_head("/fake", str(log), "aa" * 32, stmt_match)[0]
    ok, detail = cli._verify_chain_and_head("/fake", str(log), "aa" * 32, stmt_lie)
    assert not ok and "does not match" in detail


def test_chain_check_requires_a_pinned_signer(tmp_path):
    from nazelo_trust import cli
    log = tmp_path / "chain.jsonl"
    log.write_text(json.dumps({"seq": 1, "blake3_signature": "blake3:H"}) + "\n")
    ok, detail = cli._verify_chain_and_head("/fake", str(log), None, {})
    assert not ok and "expected-signer" in detail
