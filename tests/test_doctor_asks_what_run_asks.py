"""`doctor` answers READY only for what `run` will then do.

Found before launch: Isolate READY when `run` refused "backend not available"
(doctor only imported nazelo); Seal READY with
``NAZELO_TRUST_LITATOLI_BINARY=/usr/bin/false`` (it only checked the file
existed); Egress judged from a list of tools rather than the question `run`
asks; and a ``LITATOLI_SIGNING_KEY`` holding the key itself read as a missing
path. And `run`'s own refusal blamed "its runtime tool is missing from PATH"
whatever the cause.
"""
from __future__ import annotations

import os
import shutil
from dataclasses import replace

import pytest

import nazelo_trust.doctor as doctor
from nazelo_trust.doctor import readiness, run_checks
from nazelo_trust.run import TrustError, TrustRun


def _check(name):
    return next(c for c in run_checks() if c.name == name)


def test_a_binary_that_is_not_litatoli_does_not_make_seal_ready(monkeypatch):
    false = shutil.which("false") or "/bin/false"
    monkeypatch.setenv("NAZELO_TRUST_LITATOLI_BINARY", false)
    c = _check("litatoli binary")
    assert c.ok is False and "does not answer as litatoli" in c.detail
    assert readiness()["seal"][0] is False


@pytest.mark.skipif(not os.environ.get("NAZELO_TRUST_LITATOLI_BINARY")
                    and not shutil.which("litatoli"), reason="litatoli not built")
def test_the_real_binary_and_its_key_are_recognised():
    assert _check("litatoli binary").ok is True
    signer = _check("litatoli signer key (Ed25519)")
    assert signer.ok is True and len(signer.detail) == 64


def test_a_signing_key_given_as_a_value_is_a_configured_key(monkeypatch, tmp_path):
    monkeypatch.delenv("LITATOLI_KEY_FILE", raising=False)
    monkeypatch.setenv("HOME", str(tmp_path))          # no default key file
    monkeypatch.setenv("LITATOLI_SIGNING_KEY", "ab" * 32)
    c = _check("litatoli signing key (BLAKE3)")
    assert c.ok is True and "LITATOLI_SIGNING_KEY" in c.detail
    monkeypatch.setenv("LITATOLI_SIGNING_KEY", "not-a-key")
    assert _check("litatoli signing key (BLAKE3)").ok is False


def test_isolate_is_blocked_when_the_sandbox_cannot_run(monkeypatch):
    import nazelo.backends as backends
    monkeypatch.setattr(backends, "fs_launcher_status",
                        lambda: (False, "bwrap is installed but this host refuses it"))
    c = _check("sandbox backend (bwrap) runs")
    assert c.ok is False and "refuses it" in c.detail
    assert readiness()["isolate"][0] is False


def test_egress_asks_the_controller_what_run_asks_it(monkeypatch):
    import nazelo.ebpf_egress as ebpf
    monkeypatch.setattr(ebpf.EbpfEgressController, "unavailable_reason", staticmethod(
        lambda: ("ebpf_privilege_missing", "attaching the filter needs CAP_SYS_ADMIN.")))
    c = _check("eBPF egress enforcement")
    assert c.ok is False and "[ebpf_privilege_missing]" in c.detail
    monkeypatch.setattr(ebpf.EbpfEgressController, "unavailable_reason",
                        staticmethod(lambda: None))
    assert _check("eBPF egress enforcement").ok is True


def test_runs_refusal_says_why_the_backend_is_unavailable(monkeypatch, tmp_path):
    import nazelo.backends as backends
    from nazelo_trust import presets as _presets

    class _Unavailable:
        def __init__(self, **kw):
            self._run_id = kw.get("run_id")

        def is_available(self):
            return False

    monkeypatch.setattr(_presets, "_REGISTRY", {
        name: replace(_presets.get(name), build_backend=lambda **kw: _Unavailable(**kw))
        for name in _presets.names()})
    monkeypatch.setattr(backends, "fs_launcher_status",
                        lambda: (False, "bwrap is installed but this host refuses it"))
    with pytest.raises(TrustError, match="host refuses it.*doctor") as err:
        TrustRun(workspace=tmp_path / "ws",
                 evidence_log=tmp_path / "ev" / "c.jsonl").run(["true"])
    assert "missing from PATH" not in str(err.value)


def test_no_check_is_left_unexplained():
    """CI greps doctor for "blocked by: " with nothing after it."""
    for c in run_checks():
        assert c.ok or c.detail, c.name
    for ok, blockers in readiness().values():
        assert ok or blockers
    assert doctor.CAPABILITIES == ["isolate", "seal", "egress", "permit"]
