"""`run --sign` and `verify --producer-key` agree on where the envelope is.

Found before launch (t9): ``run --intoto out.json --sign`` wrote ``out.dsse``,
and ``verify out.json --producer-key …`` looked for ``out.json.dsse`` — so the
documented pair of commands failed with "no DSSE envelope", and a relying
party had to guess the name. Both now use ``out.json.dsse``; ``verify`` still
finds an ``out.dsse`` an earlier release wrote.
"""
from __future__ import annotations

import os
import shutil
import subprocess
from dataclasses import replace

import pytest
from click.testing import CliRunner

from nazelo_trust.cli import main
from nazelo_trust.run import TrustRun, dsse_path_for


def _litatoli():
    return os.environ.get("NAZELO_TRUST_LITATOLI_BINARY") or shutil.which("litatoli")


pytestmark = pytest.mark.skipif(not _litatoli(), reason="litatoli binary not built")


class _Result:
    exit_code, stdout, stderr, verified, backend_name = 0, "", "", True, "fake"


@pytest.fixture
def signed(tmp_path, monkeypatch):
    from nazelo_trust import presets as _presets

    class _Backend:
        def __init__(self, **kw):
            self._run_id = kw.get("run_id")

        def is_available(self):
            return True

        def execute(self, request):
            return _Result()

    monkeypatch.setattr(_presets, "_REGISTRY", {
        name: replace(_presets.get(name), build_backend=lambda **kw: _Backend(**kw))
        for name in _presets.names()})
    out = tmp_path / "out.json"
    TrustRun(workspace=tmp_path / "ws", evidence_log=tmp_path / "ev" / "c.jsonl",
             litatoli_binary=_litatoli(), intoto_out=out, sign_intoto=True,
             artifact_digest="blake3:" + "aa" * 32).run(["true"])
    pub = subprocess.run([_litatoli(), "export-pubkey"], capture_output=True, text=True,
                         check=True).stdout.split()[0]
    return out, pub


def test_sign_writes_where_verify_looks(signed):
    out, pub = signed
    assert dsse_path_for(out).name == "out.json.dsse" and dsse_path_for(out).exists()
    assert not out.with_suffix(".dsse").exists()
    res = CliRunner().invoke(main, ["verify", str(out), "--producer-key", pub])
    assert res.exit_code == 0, res.output


def test_verify_still_finds_the_name_an_earlier_release_wrote(signed):
    out, pub = signed
    dsse_path_for(out).rename(out.with_suffix(".dsse"))
    res = CliRunner().invoke(main, ["verify", str(out), "--producer-key", pub])
    assert res.exit_code == 0, res.output
