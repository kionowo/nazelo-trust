"""The committed examples are loadable by whoever clones the repository.

The enforcer verifies a permit's keyed-BLAKE3 MAC before it will load it, so a permit
signed with a key only we hold cannot be run by anyone else: `nazelo-trust run
--permit examples/conclusive/permit.signed.yaml` answered *"PimaTika refused the permit
(bad signature, or no signing key)"*, which reads like a broken product and was
a missing file. The key is now committed beside the permits and documented as
published (`examples/conclusive/keys/README.md`).

What these tests guard is the property, not the plumbing: every committed
example loads with the committed key and with nothing else — HOME is pointed at
an empty directory, so a developer's own key cannot be what makes them pass.
"""
from __future__ import annotations

from pathlib import Path

import pytest

_EXAMPLES = Path(__file__).resolve().parent.parent / "examples" / "conclusive"
_KEYS = _EXAMPLES / "keys"
_SIGNING = _KEYS / "example-signing.key"
_ED25519 = _KEYS / "example-ed25519.key"
_PUBKEY = _KEYS / "example-ed25519.pub"

_PERMITS = sorted(_EXAMPLES.glob("*.signed.yaml"))

pytestmark = pytest.mark.skipif(not _PERMITS, reason="no signed example permits")


def test_the_keys_are_committed_and_say_what_they_are():
    assert _SIGNING.stat().st_size == 32          # keyed-BLAKE3 MAC key
    assert _ED25519.stat().st_size == 64          # seed + public key
    # Readable on purpose: `cat` the file and it tells you it is published.
    assert _SIGNING.read_bytes() == b"nazelo-trust example key: public"
    assert _ED25519.read_bytes()[:32] == b"nazelo-trust example seed: PUBLI"
    assert _PUBKEY.read_text().strip() == _ED25519.read_bytes()[32:].hex()
    assert "published" in (_KEYS / "README.md").read_text().lower()


def test_there_is_a_signed_example_to_run():
    """A guard on the guard: if the glob found nothing, everything below would
    pass by doing nothing."""
    assert len(_PERMITS) >= 10, [p.name for p in _PERMITS]


@pytest.mark.parametrize("permit", _PERMITS, ids=lambda p: p.name)
def test_every_example_loads_with_the_committed_key_alone(permit, tmp_path, monkeypatch):
    pimatika = pytest.importorskip("pimatika")

    # Nothing of the machine's own: no key in the environment, and a HOME with
    # no ~/.config/litatoli in it. What is left is the repository.
    for name in ("LITATOLI_SIGNING_KEY", "LITATOLI_KEY_FILE",
                 "LITATOLI_ED25519_KEY", "LITATOLI_ED25519_KEY_FILE"):
        monkeypatch.delenv(name, raising=False)
    monkeypatch.setenv("HOME", str(tmp_path))

    enforcer = pimatika.PimatikaEnforcer(
        permit.read_text(encoding="utf-8"),
        signing_key_hex=_SIGNING.read_bytes().hex(),
        audit=False,
    )
    assert enforcer is not None


def test_a_key_that_is_not_the_committed_one_is_refused(tmp_path, monkeypatch):
    """The negative control: the examples are not loading because verification
    is lax."""
    pimatika = pytest.importorskip("pimatika")

    monkeypatch.setenv("HOME", str(tmp_path))
    with pytest.raises(Exception):
        pimatika.PimatikaEnforcer(
            _PERMITS[0].read_text(encoding="utf-8"),
            signing_key_hex="ab" * 32, audit=False)


@pytest.mark.parametrize("permit", _PERMITS, ids=lambda p: p.name)
def test_an_auditor_verifies_every_example_with_no_secret(permit):
    """The other half of the signature: the Ed25519 one needs no shared key, so
    a third party checks these against the published public half alone."""
    from conftest import pimatika_cli

    cli = pimatika_cli()
    if cli is None:
        pytest.skip("the PimaTika CLI is not built here (PIMATIKA_CLI)")
    import subprocess

    proc = subprocess.run(
        [cli, "verify-permit-ed25519", "--permit", str(permit),
         "--expected-pubkey", _PUBKEY.read_text().strip()],
        capture_output=True, text=True, timeout=60)
    assert proc.returncode == 0, proc.stdout + proc.stderr
    assert '"overall_ok": true' in proc.stdout
    assert '"pinned": true' in proc.stdout
