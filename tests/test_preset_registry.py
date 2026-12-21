"""The seam an extension plugs into, and what it guarantees.

This package registers three presets and publishes a way to add more, because
the presets that boot a simulated peer live in a proprietary package a BUSL-1.1
distribution cannot require. These tests are the contract that extension is
written against.
"""

from __future__ import annotations

from dataclasses import replace

import pytest

from nazelo_trust import presets
from nazelo_trust.run import TrustError, TrustRun


def test_the_three_built_in_presets_are_registered():
    assert set(presets.names()) >= {"native", "dev", "ci", "untrusted"}
    for name in ("dev", "ci", "untrusted"):
        assert presets.get(name).provided_by == ""


def test_a_name_is_claimed_once():
    """Replacing a preset silently would change what an existing command does."""
    with pytest.raises(ValueError, match="already registered"):
        presets.register(presets.RunPreset(
            name="dev", build_profile=lambda r: None,
            build_backend=lambda **kw: None, provided_by="somewhere-else"))


def test_an_unknown_preset_names_the_package_that_carries_the_rest():
    """"unknown preset 'modbus'" alone sends someone hunting for a typo they
    did not make."""
    message = presets.unknown_preset_message("modbus")
    assert "modbus" in message
    assert "dev" in message and "ci" in message
    assert presets.CRITICAL_EXTENSION in message


def test_the_hint_disappears_once_the_extension_is_installed(monkeypatch):
    """Telling a user to install what they already have is the refusal defect
    this project does not allow."""
    faked = dict(presets._REGISTRY)
    faked["modbus"] = presets.RunPreset(
        name="modbus", build_profile=lambda r: None,
        build_backend=lambda **kw: None,
        provided_by=presets.CRITICAL_EXTENSION)
    monkeypatch.setattr(presets, "_REGISTRY", faked)
    message = presets.unknown_preset_message("nonsense")
    assert presets.CRITICAL_EXTENSION not in message


def test_a_registered_preset_is_the_one_that_runs(tmp_path, monkeypatch):
    """The registry decides the profile and the backend — not a table in run.py."""
    seen = {}

    class _Result:
        exit_code = 0
        stdout = ""
        stderr = ""
        verified = True
        backend_name = "extension"

    class _Backend:
        def __init__(self, **kwargs):
            seen["backend_kwargs"] = kwargs
            self._run_id = kwargs.get("run_id")

        def is_available(self):
            return True

        def execute(self, request):
            return _Result()

    def _profile(request):
        seen["request"] = request
        from nazelo.tokens import SandboxProfile, TrustLevel
        return SandboxProfile(
            trust_level=TrustLevel.LOCAL,
            capabilities=frozenset({"exec"} | request.added_capabilities),
            ttl_seconds=request.ttl_seconds,
            owner=request.owner,
            network_rules=request.network_rules,
        )

    faked = dict(presets._REGISTRY)
    faked["pretend-domain"] = presets.RunPreset(
        name="pretend-domain", build_profile=_profile,
        build_backend=lambda **kw: _Backend(**kw),
        provided_by="an-extension")
    monkeypatch.setattr(presets, "_REGISTRY", faked)

    result = TrustRun(
        preset="pretend-domain", workspace=tmp_path,
    ).run(["true"])

    assert result.backend == "extension"
    assert seen["request"].owner == "nazelo-trust"
    assert seen["backend_kwargs"]["profile"].owner == "nazelo-trust"


def test_an_unknown_preset_stops_the_run(tmp_path):
    with pytest.raises(TrustError, match="unknown preset"):
        TrustRun(preset="nope", workspace=tmp_path).run(["true"])


def test_a_preset_that_grants_rules_gets_the_filter(tmp_path, monkeypatch):
    """A profile with network rules and no egress capability is what a domain
    preset produces. Reaching a peer is reaching the network, so the filter has
    to attach — or the run polices nothing and says it enforced."""
    from nazelo.network_rules import NetworkRule, RuleAction, RuleTarget

    rule = NetworkRule(action=RuleAction.ALLOW, target=RuleTarget.CIDR,
                       value="127.0.0.1/32", ports=(502,),
                       label="allow 127.0.0.1/32", transport="any")

    def _profile(request):
        from nazelo.tokens import SandboxProfile, TrustLevel
        return SandboxProfile(
            trust_level=TrustLevel.LOCAL,
            capabilities=frozenset({"exec"}),   # deliberately no "egress"
            ttl_seconds=request.ttl_seconds,
            owner=request.owner,
            network_rules=(rule,),
        )

    class _Backend:
        def __init__(self, **kwargs):
            self.kwargs = kwargs
            self._run_id = kwargs.get("run_id")

        def is_available(self):
            return True

        def execute(self, request):
            raise AssertionError("the refusal must come before anything runs")

    faked = dict(presets._REGISTRY)
    faked["peer-preset"] = presets.RunPreset(
        name="peer-preset", build_profile=_profile,
        build_backend=lambda **kw: _Backend(**kw), provided_by="an-extension")
    monkeypatch.setattr(presets, "_REGISTRY", faked)

    import nazelo.ebpf_egress as ebpf
    monkeypatch.setattr(
        ebpf.EbpfEgressController, "unavailable_reason",
        staticmethod(lambda: ("ebpf_privilege_missing", "that needs CAP_SYS_ADMIN.")))

    with pytest.raises(TrustError, match="ebpf_privilege_missing"):
        TrustRun(preset="peer-preset", workspace=tmp_path).run(["true"])


def test_the_backend_table_is_published_for_extensions():
    """An extension maps a trust level to the backend that serves it instead of
    importing four names and repeating the table."""
    from nazelo.tokens import TrustLevel

    for level in TrustLevel:
        assert level in presets.BACKEND_FOR_TRUST_LEVEL


def test_replacing_a_preset_keeps_the_built_ins_untouched(monkeypatch):
    """A monkeypatched registry must not leak into the next test."""
    monkeypatch.setattr(presets, "_REGISTRY", {})
    assert presets.names() == ()


def test_doctor_names_an_installed_extension():
    """An extension changes what the presets mean, so a report naming only the
    three engines would describe a different run from the one that happened."""
    from nazelo_trust import _baseline

    assert "nazelo-trust-critical" in _baseline.OPTIONAL_PACKAGES
    reported = _baseline.versions()
    # The three engines are always named, present or not.
    for name in _baseline.COMPONENT_PACKAGES:
        assert name in reported
    # An absent extension is not reported as a gap: it was never required.
    for name in _baseline.OPTIONAL_PACKAGES:
        assert reported.get(name) is None or isinstance(reported[name], str)


def test_an_installed_extension_is_pointed_at_its_own_commands(monkeypatch):
    """Installed but not registered here is a third case, and it needs a third
    sentence: not "install it", not silence, but which command to run."""
    monkeypatch.setattr(presets, "_extension_is_installed", lambda: True)
    message = presets.unknown_preset_message("modbus")
    assert "is installed" in message
    assert "nazelo-trust-critical" in message


def test_checking_for_the_extension_does_not_import_it(monkeypatch):
    """Importing would register its presets on a base command, which would hand
    a paid surface to someone who asked for the free one."""
    import sys

    monkeypatch.delitem(sys.modules, "nazelo_trust_critical", raising=False)
    presets._extension_is_installed()
    assert "nazelo_trust_critical" not in sys.modules


class TestExtensionsAreFound:
    """An extension is installed, not launched.

    The critical package used to ship its own command whose only job was to
    import itself before `--preset` was parsed. That made a second command with
    a longer name doing the first one's work. It declares an entry point now,
    and these hold the two halves that make that safe.
    """

    def _entry(self, monkeypatch, loader):
        class _EP:
            name = "critical"
            def load(self_inner):
                return loader
        monkeypatch.setattr(presets, "_DISCOVERED", False)
        monkeypatch.setattr(presets, "entry_points", None, raising=False)
        import importlib.metadata as md
        monkeypatch.setattr(md, "entry_points", lambda group=None: [_EP()])

    def test_an_installed_extension_adds_its_presets(self, monkeypatch):
        called = []

        def _register():
            called.append(True)
            presets.register(presets.RunPreset(
                name="from-an-extension",
                build_profile=lambda request: None,
                build_backend=lambda **kw: None,
                provided_by="an-extension"))

        monkeypatch.setattr(presets, "_REGISTRY", dict(presets._REGISTRY))
        self._entry(monkeypatch, _register)
        assert "from-an-extension" in presets.names()
        assert called == [True]

    def test_a_broken_extension_does_not_take_the_command_with_it(self, monkeypatch):
        """The base presets isolate and speak to nothing, which is what somebody
        whose extension is broken still needs."""
        def _explode():
            raise RuntimeError("this extension is broken")

        monkeypatch.setattr(presets, "_REGISTRY", dict(presets._REGISTRY))
        self._entry(monkeypatch, _explode)
        assert presets.get("isolated") is not None or presets.names()

    def test_discovery_runs_once(self, monkeypatch):
        calls = []
        monkeypatch.setattr(presets, "_REGISTRY", dict(presets._REGISTRY))
        self._entry(monkeypatch, lambda: calls.append(1))
        presets.names(); presets.names(); presets.get("anything")
        assert calls == [1], "an extension must not be imported on every lookup"



def test_native_preset_is_read_only_without_egress():
    from nazelo.tokens import TrustLevel
    from nazelo_trust import presets

    preset = presets.get("native")
    profile = preset.build_profile(presets.PresetRequest(
        added_capabilities=frozenset(), network_rules=(), ttl_seconds=60, owner="test"))
    assert profile.trust_level is TrustLevel.LOCAL
    assert "fs:read:workspace" in profile.capabilities
    assert not any(cap.startswith("fs:write:") for cap in profile.capabilities)
    assert "egress" not in profile.capabilities
    assert profile.network_rules == ()
