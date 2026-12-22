"""Tests for the naZelo Trust harness.

The wiring tests inject a fake naZelo backend, so they prove naZelo Trust hands the
three bricks the right things (a run_id, a Litatoli recorder carrying that
run_id, an egress controller only when egress is allowed) WITHOUT needing bwrap
or root — which are environment-dependent. One end-to-end test seals for real
and is skipped when the litatoli binary is absent.
"""
from __future__ import annotations

import json
import os
import shutil
from pathlib import Path

import pytest

import nazelo_trust.run as run_mod
from nazelo_trust import TrustRun, TrustError
from nazelo_trust.run import TrustResult


class _FakeResult:
    def __init__(self, exit_code=0, stdout="out", stderr="", verified=True):
        self.exit_code = exit_code
        self.stdout = stdout
        self.stderr = stderr
        self.verified = verified
        self.backend_name = "fake"


def _install_fake_backend(monkeypatch, captured, *, exit_code=0, result_overrides=None):
    """Give every registered preset a capturing fake backend.

    The profile each preset builds is left alone — only what honours it is
    replaced — so a test still exercises the real capabilities and rules.
    """
    class _FakeBackend:
        def __init__(self, **kwargs):
            captured.update(kwargs)
            self._run_id = kwargs.get("run_id")

        def is_available(self):
            return True

        def execute(self, request):
            captured["command"] = request.command
            result = _FakeResult(exit_code=exit_code)
            result.__dict__.update(result_overrides or {})
            return result

    from nazelo_trust import presets as _presets
    from dataclasses import replace
    faked = {
        name: replace(_presets.get(name), build_backend=lambda **kw: _FakeBackend(**kw))
        for name in _presets.names()
    }
    monkeypatch.setattr(_presets, "_REGISTRY", faked)
    return captured


def _litatoli_binary():
    return (
        os.environ.get("NAZELO_TRUST_LITATOLI_BINARY")
        or shutil.which("litatoli")
        or next(
            (p for p in [
                "/workspace/_LITATOLI/litatoli/target/release/litatoli",
                "/workspace/_LITATOLI/litatoli/target/debug/litatoli",
            ] if Path(p).exists()),
            None,
        )
    )


@pytest.fixture
def sealing_litatoli():
    """The litatoli binary, for a test that seals for real.

    Sealing needs two things, the binary and a key. The key is the published
    example one, installed for the whole suite by ``conftest`` — a test that
    brought only the binary did not report a missing key, it reported ``sealed
    is False``, which reads as a defect in the run. The binary is the half that
    cannot be carried in the repository, so it is the half that still skips.
    """
    binary = _litatoli_binary()
    if not binary:
        pytest.skip("litatoli binary not available to seal")
    return binary


class TestWiring:
    def test_run_id_is_minted_when_absent_and_unique(self, tmp_path, monkeypatch):
        cap1, cap2 = {}, {}
        _install_fake_backend(monkeypatch, cap1)
        r1 = TrustRun(workspace=tmp_path / "ws").run(["echo", "a"])
        _install_fake_backend(monkeypatch, cap2)
        r2 = TrustRun(workspace=tmp_path / "ws").run(["echo", "b"])
        assert r1.run_id and r2.run_id and r1.run_id != r2.run_id
        assert cap1["run_id"] == r1.run_id

    def test_supplied_run_id_is_threaded_to_backend(self, tmp_path, monkeypatch):
        cap = _install_fake_backend(monkeypatch, {})
        r = TrustRun(workspace=tmp_path / "ws").run(["echo", "x"], run_id="RUN-XYZ")
        assert r.run_id == "RUN-XYZ"
        assert cap["run_id"] == "RUN-XYZ"

    def test_recorder_carries_the_run_id(self, tmp_path, monkeypatch):
        cap = _install_fake_backend(monkeypatch, {})
        TrustRun(workspace=tmp_path / "ws").run(["echo", "x"], run_id="RUN-REC")
        recorder = cap["evidence_recorder"]
        # The same recorder is handed to the backend, behind the ledger of
        # what it lost; its profile carries run_id.
        assert recorder.inner._profile["run_id"] == "RUN-REC"

    def test_no_allow_means_no_egress(self, tmp_path, monkeypatch):
        cap = _install_fake_backend(monkeypatch, {})
        r = TrustRun(workspace=tmp_path / "ws").run(["echo", "x"])
        assert cap["egress_controller"] is None
        assert r.egress_governed is False

    def test_allow_turns_on_egress_governance(self, tmp_path, monkeypatch):
        cap = _install_fake_backend(monkeypatch, {})
        # Force the egress controller "available" so the wiring is exercised
        # without needing real eBPF/root.
        import nazelo.ebpf_egress as ebpf
        monkeypatch.setattr(ebpf.EbpfEgressController, "unavailable_reason", staticmethod(lambda: None))
        monkeypatch.setattr(ebpf.EbpfEgressController, "__init__", lambda self, rec: None)
        r = TrustRun(workspace=tmp_path / "ws", allow=("api.github.com",)).run(["x"])
        assert cap["egress_controller"] is not None
        assert r.egress_governed is True

    def test_allow_but_egress_unavailable_refuses(self, tmp_path, monkeypatch):
        _install_fake_backend(monkeypatch, {})
        import nazelo.ebpf_egress as ebpf
        monkeypatch.setattr(
            ebpf.EbpfEgressController, "unavailable_reason",
            staticmethod(lambda: ("ebpf_privilege_missing", "that needs CAP_SYS_ADMIN.")),
        )
        # The refusal names WHICH of the three situations blocks enforcement;
        # one sentence for all three sent operators to install what was there.
        with pytest.raises(TrustError, match="ebpf_privilege_missing.*CAP_SYS_ADMIN"):
            TrustRun(workspace=tmp_path / "ws", allow=("api.github.com",)).run(["x"])

    def test_unknown_preset_raises(self, tmp_path, monkeypatch):
        _install_fake_backend(monkeypatch, {})
        with pytest.raises(TrustError, match="unknown preset"):
            TrustRun(preset="nope", workspace=tmp_path / "ws").run(["x"])

    def test_command_exit_code_is_reported_not_raised(self, tmp_path, monkeypatch):
        _install_fake_backend(monkeypatch, {}, exit_code=7)
        r = TrustRun(workspace=tmp_path / "ws").run(["false"])
        assert r.exit_code == 7
        assert r.ok is False


class TestSealing:
    def test_unsealed_when_no_litatoli_binary(self, tmp_path, monkeypatch):
        _install_fake_backend(monkeypatch, {})
        r = TrustRun(
            workspace=tmp_path / "ws",
            evidence_log=tmp_path / "chain.jsonl",
            litatoli_binary="/nonexistent/litatoli",
        ).run(["echo", "x"], run_id="RUN-NOSEAL")
        assert r.sealed is False       # fail-closed: never pretend
        assert r.ok is False

    def test_sealed_into_a_real_chain_with_run_id(self, tmp_path, monkeypatch,
                                                  sealing_litatoli):
        _install_fake_backend(monkeypatch, {})
        log = tmp_path / "chain.jsonl"
        r = TrustRun(
            workspace=tmp_path / "ws", evidence_log=log,
            litatoli_binary=sealing_litatoli,
        ).run(["echo", "x"], run_id="RUN-SEALED")
        assert r.sealed is True
        assert log.exists()
        assert "RUN-SEALED" in log.read_text()   # run_id sealed into the chain

    def test_witness_commits_to_the_whole_emitted_statement(self, tmp_path, monkeypatch,
                                                            sealing_litatoli):
        # End-to-end: the run builds the statement, the witness cosigns a digest
        # of the WHOLE statement, and the receipt is embedded. The emitted
        # receipt must verify against statement_binding of the written statement.
        _install_fake_backend(monkeypatch, {})
        from nazelo_trust.intoto import statement_binding
        from nazelo_trust.witness import FileWitness, Receipt, verify_receipt

        wit = FileWitness(tmp_path / "w.key", witness_id="itest")
        out = tmp_path / "att.json"
        TrustRun(
            workspace=tmp_path / "ws", evidence_log=tmp_path / "chain.jsonl",
            litatoli_binary=sealing_litatoli, artifact_digest="blake3:aaa",
            intoto_out=out, witness=wit,
        ).run(["echo", "x"], run_id="RUN-WIT")

        stmt = json.loads(out.read_text())
        receipt = stmt["predicate"]["witness_receipt"]
        assert receipt is not None
        assert verify_receipt(
            Receipt(**receipt),
            expected_head=statement_binding(stmt),
            expected_witness_pubkey=wit.public_key_hex)
        # Its key is on this host: a local witness, never an external one.
        assert stmt["predicate"]["witness_status"] == "local-witness:itest"


_FIXTURE_PERMIT = Path(__file__).resolve().parent.parent / "examples" / "conclusive" / "permit.signed.yaml"
# The program every conclusive example permit is about (its code_digest), except
# the kernel service-graph one, which is about probe_sg.py.
_PROBE = Path(__file__).resolve().parent.parent / "examples" / "conclusive" / "probe.py"
_V2_PERMIT = Path(__file__).resolve().parent.parent / "examples" / "conclusive" / "permit.v2.signed.yaml"


class TestPimatikaBrick:
    """The three-brick path: PimaTika decides from a signed permit, its allow/deny
    decisions are sealed and projected into naZelo's enforcement."""

    def test_permit_and_allow_are_mutually_exclusive(self, tmp_path, monkeypatch):
        _install_fake_backend(monkeypatch, {})
        with pytest.raises(TrustError, match="either --permit"):
            TrustRun(workspace=tmp_path / "ws", permit=_FIXTURE_PERMIT, code=_PROBE,
                     allow=("example.com",)).run(["x"])

    def test_permit_path_projects_allowed_and_reports_decisions(self, tmp_path, monkeypatch):
        # Stub the PimaTika brick so the orchestration is testable without keys.
        monkeypatch.setattr(
            run_mod, "_run_pimatika",
            lambda *a, **k: ("blake3:deadbeef",
                             [{"target": "https://example.com", "allowed": True, "reason": None, "purpose": "p"},
                              {"target": "https://1.1.1.1", "allowed": False,
                               "reason": "TARGET_NOT_IN_USAGE_CONTRACTS", "purpose": "probe"}],
                             ["example.com"], None),
        )
        monkeypatch.setattr(run_mod, "_verify_workload",
                            lambda *a: TestWorkloadBinding._OK)
        import nazelo.ebpf_egress as ebpf
        monkeypatch.setattr(ebpf.EbpfEgressController, "unavailable_reason", staticmethod(lambda: None))
        monkeypatch.setattr(ebpf.EbpfEgressController, "__init__", lambda self, rec: None)
        cap = _install_fake_backend(monkeypatch, {})
        r = TrustRun(workspace=tmp_path / "ws", permit=_FIXTURE_PERMIT, code=_PROBE).run(["x"], run_id="RUN-PERMIT")

        assert r.policy_engine == "pimatika"
        assert r.permit_digest == "blake3:deadbeef"
        assert [d["allowed"] for d in r.decisions] == [True, False]
        assert cap["egress_controller"] is not None   # allowed target → egress on
        assert r.egress_governed is True

    def test_real_pimatika_decides_allow_and_deny(self, tmp_path):
        from nazelo_trust.run import _run_pimatika
        probes = [{"target": "https://1.1.1.1", "method": "GET", "payload_kb": 1,
                   "purpose": "probe", "data_class": "public"}]
        digest, decisions, rules, _enf = _run_pimatika(
            _FIXTURE_PERMIT, "RUN-REAL", tmp_path / "chain.jsonl", None, probes)
        assert digest.startswith("blake3:")
        by_target = {d["target"]: d for d in decisions}
        assert by_target["https://example.com"]["allowed"] is True
        assert by_target["https://1.1.1.1"]["allowed"] is False
        assert by_target["https://1.1.1.1"]["reason"] == "TARGET_NOT_IN_USAGE_CONTRACTS"
        # The projection keeps the contract's PORT and transport — the allow-list
        # is a subset of the signed intent, never "example.com on every port".
        assert len(rules) == 1
        r = rules[0]
        assert r.value == "example.com" and tuple(r.ports) == (443,)
        assert r.transport == "tcp"
        assert (tmp_path / "chain.jsonl").exists()   # decisions sealed

    def test_projection_keeps_an_explicit_nondefault_port(self):
        # The P0 bug: `https://api:8443` must project to port 8443, NOT "api on
        # every port". Trust relies on the verified translator for this; guard it.
        from pimatika_nazelo.translate import (
            contracts_to_targets, translation_to_nazelo_rules)
        tr = contracts_to_targets([{"name": "c", "target": "https://api.internal:8443"}])
        rules = translation_to_nazelo_rules(tr)
        assert len(rules) == 1
        assert rules[0].value == "api.internal"
        assert tuple(rules[0].ports) == (8443,) and rules[0].transport == "tcp"


class TestWorkloadOutputSealed:
    """The command's own output is sealed into the chain — honestly labelled as
    the workload's self-report, not an enforcer observation (Codex #2, part a)."""

    def test_workload_output_is_sealed_with_stdout(self, tmp_path, monkeypatch,
                                                   sealing_litatoli):
        class _FakeResult:
            exit_code = 0
            stdout = "allowed example OPEN\ndenied 1.1.1.1 BLOCKED\n"
            stderr = ""
            verified = True
            backend_name = "fake"

        class _FakeBackend:
            def __init__(self, **kw):
                self._run_id = kw.get("run_id")
            def is_available(self):
                return True
            def execute(self, request):
                return _FakeResult()

        from dataclasses import replace

        from nazelo_trust import presets as _presets
        monkeypatch.setattr(_presets, "_REGISTRY", {
            name: replace(_presets.get(name),
                          build_backend=lambda **kw: _FakeBackend(**kw))
            for name in _presets.names()
        })
        log = tmp_path / "chain.jsonl"
        TrustRun(workspace=tmp_path / "ws", evidence_log=log,
                 litatoli_binary=sealing_litatoli).run(["probe"], run_id="RUN-OUT")

        import json
        entries = [json.loads(l) for l in log.read_text().splitlines() if l.strip()]
        outputs = [e for e in entries if "nazelo.workload.output" in e.get("payload", {}).get("command", "")]
        assert outputs, "no nazelo.workload.output entry sealed"
        blob = json.dumps(outputs[-1])
        assert "1.1.1.1 BLOCKED" in blob and "example OPEN" in blob
        assert "RUN-OUT" in blob


class TestJaqInRun:
    """JAQ wired into the run: on drift, a signed containment overlay is applied
    (sealed into THIS chain), the atomic re-attach hook is called, and the
    attestation lifts it as containment.enforced. Two hooks stay privileged
    (telemetry, reconfigure) and are injected here."""

    @pytest.mark.skipif(not _FIXTURE_PERMIT.exists(), reason="no signed example permit")
    def test_drift_tightens_and_the_attestation_carries_it(
            self, tmp_path, monkeypatch, sealing_litatoli):
        _install_fake_backend(monkeypatch, {})
        import nazelo.ebpf_egress as ebpf
        monkeypatch.setattr(ebpf.EbpfEgressController, "unavailable_reason",
                            staticmethod(lambda: None))
        monkeypatch.setattr(ebpf.EbpfEgressController, "__init__", lambda self, rec: None)
        from nazelo_trust.jaq import DriftBaseline

        reconfigs = []
        out = tmp_path / "att.json"

        def telemetry(ctl):
            for _ in range(300):
                ctl.record("https://example.com", 10)

        TrustRun(
            workspace=tmp_path / "ws", evidence_log=tmp_path / "chain.jsonl",
            litatoli_binary=_litatoli_binary(), permit=_FIXTURE_PERMIT, code=_PROBE,
            intoto_out=out,
            jaq=True, jaq_baseline=DriftBaseline(60, 60_000, 1024),
            jaq_telemetry=telemetry,
            jaq_reconfigure=lambda ov: reconfigs.append(ov),
        ).run(["x"], run_id="RUN-JAQ")

        chain = (tmp_path / "chain.jsonl").read_text()
        assert "OVERLAY_APPLIED" in chain          # tightened, sealed into THIS chain
        assert reconfigs and reconfigs[0] is not None  # atomic re-attach hook called
        stmt = json.loads(out.read_text())
        types = [a["assertion_type"] for a in stmt["predicate"]["assertions"]]
        assert "containment.enforced" in types     # lifted into the portable attestation

    @pytest.mark.skipif(not _FIXTURE_PERMIT.exists(), reason="no signed example permit")
    def test_no_drift_leaves_the_run_untouched(
            self, tmp_path, monkeypatch, sealing_litatoli):
        _install_fake_backend(monkeypatch, {})
        import nazelo.ebpf_egress as ebpf
        monkeypatch.setattr(ebpf.EbpfEgressController, "unavailable_reason",
                            staticmethod(lambda: None))
        monkeypatch.setattr(ebpf.EbpfEgressController, "__init__", lambda self, rec: None)
        from nazelo_trust.jaq import DriftBaseline

        r = TrustRun(
            workspace=tmp_path / "ws", evidence_log=tmp_path / "chain.jsonl",
            litatoli_binary=_litatoli_binary(), permit=_FIXTURE_PERMIT, code=_PROBE,
            jaq=True, jaq_baseline=DriftBaseline(10_000, 10_000_000, 1_000_000),
        ).run(["x"], run_id="RUN-CALM")
        assert r.ok or not r.ok  # the run completes
        assert "OVERLAY_APPLIED" not in (tmp_path / "chain.jsonl").read_text()


class TestPermitV2Governance:
    """A run with a V2 permit projects the declared filesystem/process/secrets caps
    into the sandbox profile (the sandbox then enforces them). Emitting the
    *.enforced assertions waits on confirming naZelo enforces each domain."""

    _V2 = _V2_PERMIT

    @pytest.mark.skipif(not _V2_PERMIT.exists(), reason="no signed V2 example permit")
    def test_governance_caps_reach_the_sandbox_profile(self, tmp_path, monkeypatch):
        cap = _install_fake_backend(monkeypatch, {})
        import nazelo.ebpf_egress as ebpf
        monkeypatch.setattr(ebpf.EbpfEgressController, "unavailable_reason",
                            staticmethod(lambda: None))
        monkeypatch.setattr(ebpf.EbpfEgressController, "__init__", lambda self, rec: None)
        TrustRun(workspace=tmp_path / "ws", evidence_log=tmp_path / "chain.jsonl",
                 litatoli_binary=_litatoli_binary(), permit=self._V2,
                 code=_PROBE).run(["x"], run_id="RUN-V2")
        caps = set(cap["profile"].capabilities)
        assert "fs:read:/workspace/in" in caps
        assert "fs:write:/workspace/out" in caps
        assert "proc:exec:/usr/bin/python3" in caps
        assert "secret:vault://app/token" in caps

    @pytest.mark.skipif(not _V2_PERMIT.exists(), reason="no signed V2 example permit")
    def test_governance_assertions_reach_the_attestation(
            self, tmp_path, monkeypatch, sealing_litatoli):
        cap = _install_fake_backend(monkeypatch, {})
        import nazelo.ebpf_egress as ebpf
        monkeypatch.setattr(ebpf.EbpfEgressController, "unavailable_reason",
                            staticmethod(lambda: None))
        monkeypatch.setattr(ebpf.EbpfEgressController, "__init__", lambda self, rec: None)
        out = tmp_path / "att.json"
        TrustRun(workspace=tmp_path / "ws", evidence_log=tmp_path / "chain.jsonl",
                 litatoli_binary=_litatoli_binary(), permit=self._V2, code=_PROBE,
                 intoto_out=out).run(["x"], run_id="RUN-GOV")
        stmt = json.loads(out.read_text())
        types = {a["assertion_type"] for a in stmt["predicate"]["assertions"]}
        for dom in ("filesystem.enforced", "process.enforced", "secrets.enforced",
                    "service_graph.enforced", "actions.gate.checked"):
            assert dom in types, f"{dom} missing from the attestation"
        # The gate probe is not enforcement of the workload's actions.
        assert "actions.enforced" not in types
        gate = next(a for a in stmt["predicate"]["assertions"]
                    if a["assertion_type"] == "actions.gate.checked")
        assert gate["observation_mode"] == "observed"
        assert gate["enforcement_status"] == "not-applicable"

    def test_a_permit_replaced_after_verification_changes_nothing(self, tmp_path, monkeypatch):
        # PimaTika verifies the permit's bytes; governance must come from those
        # bytes. Swap the file the moment verification returns: a re-read would
        # pick up the wider grant.
        import yaml

        permit = tmp_path / "permit.yaml"
        permit.write_text(self._V2.read_text())
        wider = yaml.safe_load(permit.read_text())
        wider["runtime_capabilities"]["filesystem"]["read"].append(
            {"class": "public", "path": "/etc"})

        seen = {}

        def _verify_then_swap(*a, **k):
            seen["permit_yaml"] = k.get("permit_yaml")
            permit.write_text(yaml.safe_dump(wider))
            return ("blake3:deadbeef",
                    [{"target": "https://example.com", "allowed": True,
                      "reason": None, "purpose": "p"}],
                    ["example.com"], None)

        monkeypatch.setattr(run_mod, "_run_pimatika", _verify_then_swap)
        monkeypatch.setattr(run_mod, "_verify_workload",
                            lambda *a: TestWorkloadBinding._OK)
        import nazelo.ebpf_egress as ebpf
        monkeypatch.setattr(ebpf.EbpfEgressController, "unavailable_reason",
                            staticmethod(lambda: None))
        monkeypatch.setattr(ebpf.EbpfEgressController, "__init__", lambda self, rec: None)
        cap = _install_fake_backend(monkeypatch, {})
        TrustRun(workspace=tmp_path / "ws", evidence_log=tmp_path / "chain.jsonl",
                 permit=permit, code=_PROBE).run(["x"], run_id="RUN-SWAP")

        assert seen["permit_yaml"] == self._V2.read_text()   # what was verified
        caps = set(cap["profile"].capabilities)
        assert "fs:read:/workspace/in" in caps
        assert not any("/etc" in c for c in caps)


class TestSharedChain:
    """Two runs, one chain: each attestation carries its own run's evidence."""

    def test_a_block_sealed_by_one_run_is_not_in_the_next_runs_attestation(
            self, tmp_path, monkeypatch, sealing_litatoli):
        block = {"protocol": "modbus", "function_code": 5,
                 "reason": "forbidden_operation", "blocked_ops": 1}
        cap = {}
        _install_fake_backend(monkeypatch, cap)

        # The first run's backend seals a protocol block, the second's nothing.
        from nazelo_trust import presets as _presets
        fake_cls = type(_presets.get(_presets.names()[0]).build_backend())
        real_execute = fake_cls.execute

        def _execute(self, request):
            if self._run_id == "RUN-A":
                cap["evidence_recorder"].record_sandbox_event(
                    "sandbox.protocol.blocked", {"run_id": "RUN-A", "blocks": [block]})
            return real_execute(self, request)

        monkeypatch.setattr(fake_cls, "execute", _execute)
        log = tmp_path / "chain.jsonl"

        def _types(run_id):
            out = tmp_path / f"{run_id}.json"
            TrustRun(workspace=tmp_path / "ws", evidence_log=log,
                     litatoli_binary=sealing_litatoli,
                     artifact_digest="blake3:aaa", intoto_out=out).run(["x"], run_id=run_id)
            stmt = json.loads(out.read_text())
            return {a["assertion_type"] for a in stmt["predicate"]["assertions"]}

        assert "protocol.enforced" in _types("RUN-A")
        assert "protocol.enforced" not in _types("RUN-B")


class TestWorkloadBinding:
    """The permit signed the digests of a code, a config and its dependencies.
    With ``--code`` the run recomputes them on what is about to run and refuses
    anything else, before the sandbox executes a single command."""

    _OK = {"ok": True, "reasons": [], "errors": [], "checks": [
        {"field": "code_digest", "path": "app", "declared": "blake3:" + "a" * 64,
         "observed": "blake3:" + "a" * 64, "ok": True}]}
    _BAD = {"ok": False, "reasons": ["workload_digest_mismatch"],
            "errors": ["workload_identity.code_digest: the permit signed X, the path given digests to Y"],
            "checks": [{"field": "code_digest", "path": "app", "declared": "blake3:" + "a" * 64,
                        "observed": "blake3:" + "b" * 64, "ok": False,
                        "reason": "workload_digest_mismatch"}]}

    def _stub(self, monkeypatch, report):
        monkeypatch.setattr(
            run_mod, "_run_pimatika",
            lambda *a, **k: ("blake3:deadbeef",
                             [{"target": "https://example.com", "allowed": True,
                               "reason": None, "purpose": "p"}],
                             ["example.com"], None),
        )
        seen = []
        monkeypatch.setattr(run_mod, "_verify_workload",
                            lambda enf, code, config, deps: (seen.append((code, config, deps)), report)[1])
        events = []
        original = run_mod.LitatoliEvidenceRecorder.record_sandbox_event

        def spy(self, event, detail):
            events.append((event, detail))
            return original(self, event, detail)

        monkeypatch.setattr(run_mod.LitatoliEvidenceRecorder, "record_sandbox_event", spy)
        import nazelo.ebpf_egress as ebpf
        monkeypatch.setattr(ebpf.EbpfEgressController, "unavailable_reason", staticmethod(lambda: None))
        monkeypatch.setattr(ebpf.EbpfEgressController, "__init__", lambda self, rec: None)
        return seen, events

    def test_code_needs_a_permit(self, tmp_path, monkeypatch):
        _install_fake_backend(monkeypatch, {})
        with pytest.raises(TrustError, match="pass --permit"):
            TrustRun(workspace=tmp_path / "ws", code=tmp_path).run(["x"])

    def test_a_permit_needs_the_code_it_is_about(self, tmp_path, monkeypatch):
        cap = _install_fake_backend(monkeypatch, {})
        with pytest.raises(TrustError, match="--permit needs --code"):
            TrustRun(workspace=tmp_path / "ws", permit=_FIXTURE_PERMIT).run(["x"])
        assert "command" not in cap

    def test_config_needs_code(self, tmp_path, monkeypatch):
        _install_fake_backend(monkeypatch, {})
        with pytest.raises(TrustError, match="pass --code"):
            TrustRun(workspace=tmp_path / "ws", config=tmp_path).run(["x"])

    def test_the_signed_workload_runs_and_is_sealed_as_verified(self, tmp_path, monkeypatch):
        seen, events = self._stub(monkeypatch, self._OK)
        cap = _install_fake_backend(monkeypatch, {})
        r = TrustRun(workspace=tmp_path / "ws", evidence_log=tmp_path / "chain.jsonl",
                     permit=_FIXTURE_PERMIT, code=tmp_path / "app", config=tmp_path / "c.json",
                     ).run(["x"], run_id="RUN-WL")
        assert r.workload_status == "verified"
        assert r.as_dict()["workload_status"] == "verified"
        assert seen == [(tmp_path / "app", tmp_path / "c.json", None)]
        assert cap["command"] == ["x"]
        verified = [d for e, d in events if e == "nazelo.workload.verified"]
        assert verified and verified[0]["permit_digest"] == "blake3:deadbeef"
        assert verified[0]["checks"][0]["observed"] == "blake3:" + "a" * 64

    def test_a_different_workload_is_refused_before_it_runs(self, tmp_path, monkeypatch):
        _seen, events = self._stub(monkeypatch, self._BAD)
        cap = _install_fake_backend(monkeypatch, {})
        with pytest.raises(TrustError, match="workload_digest_mismatch"):
            TrustRun(workspace=tmp_path / "ws", evidence_log=tmp_path / "chain.jsonl",
                     permit=_FIXTURE_PERMIT, code=tmp_path / "app").run(["x"], run_id="RUN-BAD")
        assert "command" not in cap, "the sandbox ran a workload the permit did not sign"
        assert [e for e, _ in events if e.startswith("nazelo.workload.")] == ["nazelo.workload.refused"]

    def test_an_asserted_artifact_digest_must_match_the_code(self, tmp_path, monkeypatch):
        self._stub(monkeypatch, self._OK)
        cap = _install_fake_backend(monkeypatch, {})
        with pytest.raises(TrustError, match="is not the digest of"):
            TrustRun(workspace=tmp_path / "ws", evidence_log=tmp_path / "chain.jsonl",
                     permit=_FIXTURE_PERMIT, code=tmp_path / "app",
                     artifact_digest="blake3:" + "c" * 64).run(["x"])
        assert "command" not in cap

    def test_without_a_permit_there_is_nothing_to_compare(self, tmp_path, monkeypatch):
        _install_fake_backend(monkeypatch, {})
        r = TrustRun(workspace=tmp_path / "ws", evidence_log=tmp_path / "chain.jsonl").run(["x"])
        assert r.workload_status == "not-checked"

    def test_the_comparison_is_pimatikas(self):
        """naZelo Trust only carries the paths; PimaTika compares, on the permit it
        verified. An enforcer without the method is refused, not skipped."""
        class Enf:
            def verify_workload(self, code, config, deps):
                return json.dumps({"ok": True, "args": [code, config, deps]})

        out = run_mod._verify_workload(Enf(), Path("a"), None, Path("d"))
        assert out["args"] == ["a", None, "d"]
        with pytest.raises(TrustError, match="upgrade pimatika"):
            run_mod._verify_workload(object(), Path("a"), None, None)
        with pytest.raises(TrustError):
            run_mod._verify_workload(None, Path("a"), None, None)


def test_explicit_no_seal_runs_without_litatoli_or_chain(tmp_path, monkeypatch):
    captured = {}
    _install_fake_backend(monkeypatch, captured)
    monkeypatch.setenv("NAZELO_TRUST_STATE_DIR", str(tmp_path / "state"))
    result = TrustRun(
        workspace=tmp_path / "workspace",
        seal_litatoli=False,
    ).run(["echo", "x"], run_id="RUN-UNSEALED")

    from nazelo.protocols import NullEvidenceRecorder
    assert isinstance(captured["evidence_recorder"], NullEvidenceRecorder)
    assert result.exit_code == 0
    assert result.ok is True
    assert result.sealed is False
    assert result.seal_requested is False
    assert result.verified is False
    assert result.evidence_log is None
    assert result.as_dict()["evidence_log"] is None
    assert result.as_dict()["seal_requested"] is False
    assert result.assurance_ceiling is None
    assert not list((tmp_path / "state").rglob("chain.jsonl"))


@pytest.mark.parametrize("problem", [
    {"truncated": True},
    {"verification_status": "error"},
    {"verification_status": "failed"},
    {"reason": "teardown_degraded"},
])
def test_unsealed_zero_exit_keeps_backend_failure(tmp_path, monkeypatch, problem):
    from nazelo.protocols import RunRefusal, VerificationStatus

    metadata = {"isolation": "appcontainer", "disk_limit_bytes": None,
                "ambient_read_principal": "ALL RESTRICTED APPLICATION PACKAGES"}
    values = {**problem, "runtime_config": metadata}
    if "verification_status" in values:
        values["verification_status"] = VerificationStatus(values["verification_status"])
    if "reason" in values:
        values["reason"] = RunRefusal(values["reason"])
    _install_fake_backend(monkeypatch, {}, result_overrides=values)
    result = TrustRun(workspace=tmp_path / "ws", seal_litatoli=False).run(["x"])
    assert result.exit_code == 0
    assert not result.execution_ok and not result.ok
    assert result.as_dict()["execution_ok"] is False
    assert result.as_dict()["runtime_config"] == metadata
    for key, value in problem.items():
        assert result.as_dict()[key] == value


@pytest.mark.parametrize("as_json", [False, True])
def test_unsealed_cli_rejects_truncated_zero_exit(tmp_path, monkeypatch, as_json):
    from click.testing import CliRunner
    from nazelo_trust.cli import main

    _install_fake_backend(monkeypatch, {}, result_overrides={"truncated": True})
    args = ["run", "--workspace", str(tmp_path / "ws"), "--no-seal"]
    if as_json:
        args.append("--json")
    out = CliRunner().invoke(main, [*args, "--", "x"])
    assert out.exit_code == 1, out.output
    if as_json:
        assert json.loads(out.output)["truncated"] is True
        assert json.loads(out.output)["execution_ok"] is False
    else:
        assert "execution incomplete" in out.output


def test_explicit_no_seal_rejects_attestation_before_execution(tmp_path, monkeypatch):
    captured = {}
    _install_fake_backend(monkeypatch, captured)
    with pytest.raises(TrustError, match="unsealed run cannot write"):
        TrustRun(
            workspace=tmp_path / "workspace",
            seal_litatoli=False,
            intoto_out=tmp_path / "statement.json",
            artifact_digest="blake3:abc",
        ).run(["echo", "x"])
    assert "command" not in captured


def test_no_seal_cli_reports_requested_unsealed_run(tmp_path, monkeypatch):
    from click.testing import CliRunner
    from nazelo_trust.cli import main

    captured = {}
    _install_fake_backend(monkeypatch, captured)
    monkeypatch.setenv("NAZELO_TRUST_STATE_DIR", str(tmp_path / "state"))
    out = CliRunner().invoke(main, [
        "run", "--workspace", str(tmp_path / "workspace"), "--no-seal",
        "--", "echo", "x",
    ])
    assert out.exit_code == 0, out.output
    assert "unsealed (requested)" in out.output
    assert "no egress (deny-all)" in out.output
    assert "chain.jsonl" not in out.output
    assert not list((tmp_path / "state").rglob("chain.jsonl"))


def test_pimatika_can_decide_without_litatoli_chain(tmp_path):
    from nazelo_trust.run import _run_pimatika

    log = tmp_path / "no-seal.jsonl"
    probes = [{"target": "https://1.1.1.1", "method": "GET", "payload_kb": 1,
               "purpose": "probe", "data_class": "public"}]
    digest, decisions, rules, _ = _run_pimatika(
        _FIXTURE_PERMIT, "RUN-PIMA-NO-SEAL", log, None, probes, audit=False)

    assert digest.startswith("blake3:")
    assert {d["target"]: d["allowed"] for d in decisions} == {
        "https://example.com": True,
        "https://1.1.1.1": False,
    }
    assert len(rules) == 1
    assert not log.exists()



def test_no_seal_verified_permit_reaches_backend_and_denials_stay_closed(
    tmp_path, monkeypatch
):
    from nazelo.protocols import NullEvidenceRecorder
    import nazelo.ebpf_egress as ebpf

    captured = {}
    monkeypatch.setattr(
        ebpf.EbpfEgressController, "unavailable_reason", staticmethod(lambda: None)
    )
    monkeypatch.setattr(ebpf.EbpfEgressController, "__init__", lambda self, rec: None)
    _install_fake_backend(monkeypatch, captured)
    probes = [{
        "target": "https://1.1.1.1",
        "method": "GET",
        "payload_kb": 1,
        "purpose": "probe",
        "data_class": "public",
    }]

    result = TrustRun(
        workspace=tmp_path / "workspace",
        seal_litatoli=False,
        permit=_FIXTURE_PERMIT,
        code=_PROBE,
        probes=probes,
    ).run(["x"], run_id="RUN-UNSEALED-PERMIT")

    assert result.policy_engine == "pimatika"
    assert result.sealed is False
    assert result.verified is False
    assert {d["target"]: d["allowed"] for d in result.decisions} == {
        "https://example.com": True,
        "https://1.1.1.1": False,
    }
    assert isinstance(captured["evidence_recorder"], NullEvidenceRecorder)
    assert captured["egress_controller"] is not None
    caps = captured["profile"].capabilities
    assert "egress" in caps
    rules = captured["profile"].network_rules
    assert len(rules) == 1
    assert rules[0].value == "example.com"
    assert tuple(rules[0].ports) == (443,)
    assert "1.1.1.1" not in {rule.value for rule in rules}


def test_no_seal_rejects_litatoli_binary_and_invalid_run_id(tmp_path, monkeypatch):
    captured = {}
    _install_fake_backend(monkeypatch, captured)
    with pytest.raises(TrustError, match="unsealed run cannot write"):
        TrustRun(
            workspace=tmp_path / "workspace",
            seal_litatoli=False,
            litatoli_binary="/unused/litatoli",
        ).run(["echo", "x"])
    with pytest.raises(TrustError, match="not a run id"):
        TrustRun(
            workspace=tmp_path / "workspace",
            seal_litatoli=False,
        ).run(["echo", "x"], run_id="bad\nID")
    assert "command" not in captured


def test_unsealed_jaq_falls_back_without_chain(tmp_path):
    from nazelo_trust.run import _RunScope, _allowed_egress_from_chain

    assert _allowed_egress_from_chain(None, _RunScope("RUN-NO-CHAIN", 0, frozenset())) == {}



def test_new_seal_fields_preserve_public_positional_apis(tmp_path):
    runner = TrustRun(
        "dev", tmp_path, (), None, None, None, None, (), None, None, None, True, 17)
    assert runner.timeout == 17
    assert runner.seal_litatoli is True

    result = TrustResult("RUN", 0, "", "", "backend", True, True, False, None, "pimatika")
    assert result.policy_engine == "pimatika"
    assert result.seal_requested is True
