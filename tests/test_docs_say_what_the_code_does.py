"""The getting-started guide says what the code does.

Found before launch: its egress example, ``--allow api.github.com --allow
port:443``, read as "GitHub over HTTPS" and opened port 443 to every
destination — a port rule has no host. These tests hold the guide to the
behaviour it describes, where a sentence going stale would mislead.
"""
from __future__ import annotations

import re
from pathlib import Path

from nazelo_trust.run import _parse_allow_rules, default_evidence_log, dsse_path_for

_DOCS = Path(__file__).resolve().parent.parent / "docs"
_GUIDE = (_DOCS / "GETTING-STARTED.md").read_text(encoding="utf-8")
_README = (_DOCS.parent / "README.md").read_text(encoding="utf-8")


def _commands(text):
    """Every `nazelo-trust run` command in a fenced block, continuation lines joined."""
    blocks = re.findall(r"```bash\n(.*?)```", text, flags=re.S)
    joined = "\n".join(b.replace("\\\n", " ") for b in blocks)
    return [line for line in joined.splitlines() if "nazelo-trust run" in line]


def test_no_example_pairs_a_host_with_a_port_rule_for_every_destination():
    for cmd in _commands(_GUIDE) + _commands(_README):
        assert not re.search(r"--allow\s+port:\d+", cmd), cmd


def test_a_port_rule_is_still_what_the_guide_says_it_is():
    """If naZelo ever scoped a port rule to a host, the warning would be wrong."""
    (rule,) = _parse_allow_rules(("port:443",))
    assert rule.ports == (443,) and rule.target.value == "port"
    (domain,) = _parse_allow_rules(("api.github.com",))
    assert set(domain.ports) == {80, 443}
    assert "to every destination" in _GUIDE.replace("\n", " ").replace("**", "")


def test_the_documented_chain_location_is_the_default(tmp_path, monkeypatch):
    monkeypatch.delenv("NAZELO_TRUST_STATE_DIR", raising=False)
    monkeypatch.delenv("XDG_STATE_HOME", raising=False)
    monkeypatch.setenv("HOME", str(tmp_path))
    log = default_evidence_log(tmp_path / "proj")
    assert str(log).startswith(str(tmp_path / ".local/state/nazelo-trust/evidence/proj-"))
    assert "~/.local/state/nazelo-trust/evidence/" in _GUIDE
    assert ".nazelo-trust/evidence" not in _GUIDE + _README


def test_the_documented_envelope_name_is_the_one_sign_writes():
    assert dsse_path_for(Path("out.json")).name == "out.json.dsse"
    assert "out.json.dsse" in _GUIDE
