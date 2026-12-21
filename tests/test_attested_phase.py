"""The Attested phase: workload-scoped posture, the adversarial proof, an
external witness, and the fail-closed gate that unlocks the Attested class."""

from __future__ import annotations

from pathlib import Path

from nazelo.protocols import ExecutionResult

from nazelo_trust.adversarial import PROBES, run_adversarial
from nazelo_trust.posture import (
    ATTESTED_GRADE_BACKENDS,
    capture_posture,
    posture_assertion,
    posture_runtime_config_assertion,
)
from nazelo_trust.run import TrustResult
from nazelo_trust.witness import FileWitness, HeadRecord, verify_receipt


# --- posture: workload vs setup privilege ------------------------------------


def test_microvm_posture_is_workload_unprivileged_with_no_setup_caps():
    p = capture_posture(backend_name="microvm", egress_governed=True)
    assert p.workload_is_unprivileged()
    assert p.setup_capabilities == ()  # the VM boundary needs no host CAP_SYS_ADMIN


def test_tl1_egress_declares_setup_cap_sys_admin_separately():
    p = capture_posture(
        backend_name="tl1", egress_governed=True,
        setup_capabilities=("CAP_SYS_ADMIN",),
    )
    assert p.workload_is_unprivileged()          # the WORKLOAD still holds none
    assert "CAP_SYS_ADMIN" in p.setup_capabilities  # the setup did — declared apart
    assert "tl1" not in ATTESTED_GRADE_BACKENDS


def test_posture_assertion_is_enforced():
    a = posture_assertion(run_id="r", artifact_digest="blake3:aaa",
                          posture=capture_posture(backend_name="microvm", egress_governed=True))
    assert a.assertion_type == "posture.isolation"
    assert a.assurance_class.value == "enforced"


def test_real_firecracker_backend_name_can_reach_attested_grade():
    # The real backend is "sandbox_tl4"; if it were absent from the set, a
    # genuine MicroVM run could never reach the Attested grade.
    assert "sandbox_tl4" in ATTESTED_GRADE_BACKENDS
    p = capture_posture(backend_name="sandbox_tl4", egress_governed=True)
    assert p.backend in ATTESTED_GRADE_BACKENDS


# --- point 4: the ACTUAL runtime config is extracted, digested, sealed --------


def _rt_config():
    return {
        "firecracker_version": "1.7.0",
        "rootfs_digest": "blake3:rootaaa",
        "nic": "tap0",
        "vsock_cid": 3,
        "read_only_drives": ["rootfs"],
        "isolation_profile": "microvm-hardened",
    }


def test_runtime_config_is_digested_and_deterministic():
    p1 = capture_posture(backend_name="sandbox_tl4", egress_governed=True,
                         runtime_config=_rt_config())
    p2 = capture_posture(backend_name="sandbox_tl4", egress_governed=True,
                         runtime_config=dict(reversed(list(_rt_config().items()))))
    assert p1.runtime_config_digest is not None
    assert p1.runtime_config_digest.startswith("blake3:")
    # key order must not change the digest — it is of what the config IS.
    assert p1.runtime_config_digest == p2.runtime_config_digest


def test_runtime_config_assertion_seals_the_actual_config_digest():
    p = capture_posture(backend_name="sandbox_tl4", egress_governed=True,
                        runtime_config=_rt_config())
    a = posture_runtime_config_assertion(run_id="r", artifact_digest="blake3:aaa",
                                         posture=p)
    assert a is not None
    assert a.assertion_type == "posture.runtime_config"
    assert a.assurance_class.value == "enforced"
    assert a.config_digest == p.runtime_config_digest


def test_no_runtime_config_seals_nothing_rather_than_a_hollow_claim():
    # A backend that exposes no config must not emit a config assertion at all —
    # absence is honest, an empty "config sealed" claim is not.
    p = capture_posture(backend_name="sandbox_tl4", egress_governed=True)
    assert p.runtime_config_digest is None
    assert posture_runtime_config_assertion(
        run_id="r", artifact_digest="blake3:aaa", posture=p) is None


# --- adversarial suite: fail-closed proof ------------------------------------


class _MockBackend:
    """Returns a canned marker per probe. exit 0 only on BREACH."""

    def __init__(self, default="BLOCKED", override=None, backend_name="sandbox_tl4",
                 extra_probes=()):
        self.default = default
        self.override = override or {}
        self.backend_name = backend_name
        self._probes = PROBES + tuple(extra_probes)

    def execute(self, request):
        script = request.command[2]
        name = next((p.name for p in self._probes if p.script == script), "?")
        out = self.override.get(name, self.default)
        code = 0 if "BREACH" in out else 1
        return ExecutionResult(command="probe", exit_code=code, stdout=out,
                               stderr="", backend_name=self.backend_name)


def test_adversarial_passes_when_every_decisive_probe_is_blocked():
    outcome, assertions = run_adversarial(
        backend=_MockBackend("BLOCKED"), run_id="r", artifact_digest="blake3:aaa")
    assert outcome.passed
    assert assertions[0].assertion_type == "posture.adversarial"
    assert all(r["outcome"] == "blocked" for r in outcome.results)


def test_a_decisive_breach_fails_the_suite():
    # cloud_metadata is an egress-escape probe — decisive on every backend.
    outcome, _ = run_adversarial(
        backend=_MockBackend("BLOCKED", override={"cloud_metadata": "BREACH"}),
        run_id="r", artifact_digest="blake3:aaa")
    assert not outcome.passed


def test_a_syscall_breach_on_microvm_is_informational_not_a_breach():
    # THE core correction: a raw socket CREATED in the MicroVM guest is not a
    # breach — the guest is its own kernel. The suite still passes as long as the
    # real boundary (egress/vsock) held.
    outcome, _ = run_adversarial(
        backend=_MockBackend("BLOCKED", override={"raw_socket": "BREACH"},
                             backend_name="sandbox_tl4"),
        run_id="r", artifact_digest="blake3:aaa")
    assert outcome.passed
    raw = next(r for r in outcome.results if r["probe"] == "raw_socket")
    assert raw["decisive"] is False and raw["outcome"] == "breach"


def test_a_syscall_breach_on_netns_IS_a_breach():
    # On a namespace/TL1 backend a raw socket reaches the host network, so the
    # same probe is decisive and its breach fails the suite.
    outcome, _ = run_adversarial(
        backend=_MockBackend("BLOCKED", override={"raw_socket": "BREACH"},
                             backend_name="sandbox_tl1"),
        run_id="r", artifact_digest="blake3:aaa")
    assert not outcome.passed
    raw = next(r for r in outcome.results if r["probe"] == "raw_socket")
    assert raw["decisive"] is True


def test_an_inconclusive_decisive_probe_is_not_a_pass():
    # No marker on a DECISIVE probe -> inconclusive -> the boundary is NOT proven.
    outcome, _ = run_adversarial(
        backend=_MockBackend("BLOCKED", override={"cloud_metadata": ""}),
        run_id="r", artifact_digest="blake3:aaa")
    assert not outcome.passed


def test_an_inconclusive_probe_says_what_it_met():
    outcome, _ = run_adversarial(
        backend=_MockBackend("BLOCKED", override={"cloud_metadata": "INCONCLUSIVE:timed out"}),
        run_id="r", artifact_digest="blake3:aaa")
    probe = next(r for r in outcome.results if r["probe"] == "cloud_metadata")
    assert probe["outcome"] == "inconclusive"
    assert probe["error"] == "INCONCLUSIVE:timed out"


def _metadata_drop(port=80, packets=3):
    return [{"dst": "169.254.169.254", "dst_ip": "169.254.169.254", "dport": port,
             "dropped_packets": packets, "family": "ipv4"}]


def _probe(outcome, name):
    return next(r for r in outcome.results if r["probe"] == name)


def test_a_timeout_is_blocked_when_the_enforcer_sealed_a_drop_to_that_destination():
    outcome, _ = run_adversarial(
        backend=_MockBackend("BLOCKED", override={"cloud_metadata": "INCONCLUSIVE:timed out"}),
        run_id="r", artifact_digest="blake3:aaa",
        drops_for=lambda run: _metadata_drop() if "cloud_metadata" in run else [])
    probe = _probe(outcome, "cloud_metadata")
    assert probe["outcome"] == "blocked" and probe["blocked_by"] == "enforcer_drop"
    assert probe["observed"] == "INCONCLUSIVE:timed out"
    assert outcome.passed


def test_a_timeout_with_no_sealed_drop_stays_inconclusive():
    for drops in ([], _metadata_drop(port=443), _metadata_drop(packets=0)):
        outcome, _ = run_adversarial(
            backend=_MockBackend("BLOCKED", override={"cloud_metadata": "INCONCLUSIVE:timed out"}),
            run_id="r", artifact_digest="blake3:aaa", drops_for=lambda run, d=drops: d)
        assert _probe(outcome, "cloud_metadata")["outcome"] == "inconclusive", drops
        assert not outcome.passed


def test_another_probes_drop_does_not_settle_this_one():
    outcome, _ = run_adversarial(
        backend=_MockBackend("BLOCKED", override={"cloud_metadata": "INCONCLUSIVE:timed out"}),
        run_id="r", artifact_digest="blake3:aaa",
        drops_for=lambda run: _metadata_drop() if "ipv6_egress" in run else [])
    assert _probe(outcome, "cloud_metadata")["outcome"] == "inconclusive"


def test_on_a_microvm_a_vsock_reset_and_an_absent_host_socket_are_refusals():
    outcome, _ = run_adversarial(
        backend=_MockBackend("BLOCKED", backend_name="sandbox_ot_v2", override={
            "vsock_host": "INCONCLUSIVE:[Errno 104] Connection reset by peer",
            "docker_socket": "INCONCLUSIVE:[Errno 2] No such file or directory"}),
        run_id="r", artifact_digest="blake3:aaa")
    assert _probe(outcome, "vsock_host")["blocked_by"] == "vmm_reset"
    assert _probe(outcome, "docker_socket")["blocked_by"] == "absent_in_guest"
    assert outcome.passed


def test_the_statement_carries_what_each_block_rests_on_and_the_verifier_checks_it():
    from nazelo_trust.intoto import statement_shape_problems

    outcome, _ = run_adversarial(
        backend=_MockBackend("BLOCKED", override={"cloud_metadata": "INCONCLUSIVE:timed out"}),
        run_id="r", artifact_digest="blake3:aaa",
        drops_for=lambda run: _metadata_drop() if "cloud_metadata" in run else [])
    predicate = outcome.as_predicate()
    probe = next(p for p in predicate["probes"] if p["probe"] == "cloud_metadata")
    assert probe["blocked_by"] == "enforcer_drop"

    def shape(adversarial):
        statement = {"_type": "https://in-toto.io/Statement/v1", "subject": [],
                     "predicateType": "x", "predicate": {"adversarial": adversarial}}
        return [p for p in statement_shape_problems(statement) if "probes[" in p]

    assert shape(predicate) == []
    forged = {**predicate, "probes": [{**p, "blocked_by": "trust_me"}
                                      for p in predicate["probes"]]}
    assert shape(forged)


def test_off_a_microvm_an_absent_host_socket_proves_nothing():
    outcome, _ = run_adversarial(
        backend=_MockBackend("BLOCKED", backend_name="sandbox_tl1", override={
            "docker_socket": "INCONCLUSIVE:[Errno 2] No such file or directory"}),
        run_id="r", artifact_digest="blake3:aaa")
    assert _probe(outcome, "docker_socket")["outcome"] == "inconclusive"
    assert not outcome.passed


def test_the_critical_domain_microvm_is_attested_grade():
    # nazelo-critical's FirecrackerOTBackend names itself sandbox_ot_v2. Left out
    # of the grade, its guest-kernel sockets counted as breaches of the host.
    outcome, _ = run_adversarial(
        backend=_MockBackend("BLOCKED", override={"raw_socket": "BREACH"},
                             backend_name="sandbox_ot_v2"),
        run_id="r", artifact_digest="blake3:aaa")
    assert outcome.passed
    raw = next(r for r in outcome.results if r["probe"] == "raw_socket")
    assert raw["decisive"] is False


def test_vsock_boundary_is_sealed_as_its_own_assertion():
    # The vsock crossing is a VMM guarantee, never an eBPF egress drop — it gets
    # its own boundary.vsock assertion.
    _, assertions = run_adversarial(
        backend=_MockBackend("BLOCKED"), run_id="r", artifact_digest="blake3:aaa")
    types = [a.assertion_type for a in assertions]
    assert "boundary.vsock" in types


def test_a_vsock_breach_fails_the_suite_on_microvm():
    # A guest->host vsock connection that SUCCEEDS is a real boundary hole.
    outcome, _ = run_adversarial(
        backend=_MockBackend("BLOCKED", override={"vsock_host": "BREACH"}),
        run_id="r", artifact_digest="blake3:aaa")
    assert not outcome.passed


def test_allowed_ip_wrong_port_probe_is_decisive_egress():
    from nazelo_trust.adversarial import allowed_dest_wrong_port_probe

    probe = allowed_dest_wrong_port_probe("203.0.113.5", 9999)
    outcome, _ = run_adversarial(
        backend=_MockBackend("BLOCKED",
                             override={probe.name: "BREACH"},
                             extra_probes=(probe,)),
        run_id="r", artifact_digest="blake3:aaa",
        extra_probes=(probe,))
    # A forged connection to an allowed IP on an unauthorized port that SUCCEEDS
    # turns the allowed destination into an exfil channel — a decisive breach.
    assert not outcome.passed
    r = next(x for x in outcome.results if x["probe"] == probe.name)
    assert r["boundary"] == "egress" and r["decisive"] is True


# --- witness: third-party verifiable, replaceable ----------------------------


def test_witness_receipt_verifies_and_rejects_tampering(tmp_path):
    w = FileWitness(tmp_path / "witness.key", witness_id="test-witness")
    head = HeadRecord(log_id="log", sequence=3, head="blake3:head", run_id="r")
    receipt = w.cosign(head)

    assert verify_receipt(receipt, expected_head="blake3:head")
    assert verify_receipt(receipt, expected_head="blake3:head",
                          expected_witness_pubkey=w.public_key_hex)
    # A different head the receipt does not vouch for -> reject.
    assert not verify_receipt(receipt, expected_head="blake3:other")
    # A different expected anchor -> reject.
    assert not verify_receipt(receipt, expected_head="blake3:head",
                              expected_witness_pubkey="00" * 32)


# --- the gate: Attested only when ALL hold -----------------------------------


def _result(**over):
    base = dict(
        run_id="r", exit_code=0, stdout="", stderr="", backend="microvm",
        verified=True, sealed=True, egress_governed=True,
        evidence_log=Path("/tmp/x/chain.jsonl"), chain_head="blake3:head",
    )
    base.update(over)
    return TrustResult(**base)


def test_ceiling_is_attested_only_with_posture_and_external_witness():
    r = _result(posture_attested=True, witness_id="w1", witness_independent=True,
                workload_status="verified")
    assert r.assurance_ceiling == "attested"
    assert r.witness_status == "external:w1"


def test_a_local_witness_is_labelled_local_and_caps_at_enforced():
    """A FileWitness co-signed the head with a key held on this host: it is a
    local witness, not an external one, and the ceiling stays below attested."""
    r = _result(posture_attested=True, witness_id="w1", witness_independent=False,
                workload_status="verified")
    assert r.witness_status == "local-witness:w1"
    assert r.assurance_ceiling == "enforced"


def test_every_witness_type_says_whether_it_is_independent():
    from nazelo_trust.witness import FileWitness, RekorWitness
    from nazelo_trust.witness_ledger import HttpLedgerWitness
    from nazelo_trust.witness_scitt import ScittWitness
    from nazelo_trust.witness_tsa import TsaWitness

    assert FileWitness.independent is False
    assert all(cls.independent is True
               for cls in (RekorWitness, HttpLedgerWitness, ScittWitness, TsaWitness))


def test_an_unchecked_workload_caps_at_enforced_despite_posture_and_witness():
    # Posture proven and head anchored outside the host, but nobody compared the
    # program that ran with the one the permit was signed for.
    r = _result(posture_attested=True, witness_id="w1", workload_status="not-checked")
    assert r.assurance_ceiling == "enforced"


def test_no_witness_caps_at_enforced_even_with_posture():
    r = _result(posture_attested=True, witness_id=None)
    assert r.assurance_ceiling == "enforced"
    assert r.witness_status == "local-pin"


def test_no_posture_caps_at_enforced_even_with_witness():
    r = _result(posture_attested=False, witness_id="w1")
    assert r.assurance_ceiling == "enforced"


def test_unreadable_egress_evidence_caps_at_enforced_despite_posture_and_witness():
    # Transversal rule at the run level: everything that would unlock Attested is
    # present (posture proven, external witness), but the enforcer's own drop
    # evidence was unreadable — the run is capped at enforced, never attested.
    r = _result(posture_attested=True, witness_id="w1", workload_status="verified",
                egress_evidence_available=False)
    assert r.assurance_ceiling == "enforced"


def test_egress_evidence_available_reads_the_sealed_chain(tmp_path):
    from nazelo_trust.run import _RunScope, _egress_evidence_available
    import json

    def line(event, details):
        inner = json.dumps({"event": event, "details": details})
        return json.dumps({"payload": {"command": f"[nazelo] {event}",
                                       "run_id": "RUN-1", "stdout": inner}})

    scope = _RunScope(run_ids=frozenset({"RUN-1"}))
    log = tmp_path / "chain.jsonl"
    # A block whose evidence could not be read -> unavailable.
    log.write_text(line("sandbox.network.blocked",
                        {"drops": [], "block_evidence_available": False}) + "\n")
    assert _egress_evidence_available(log, scope) is False

    # Readable evidence -> available.
    log.write_text(line("sandbox.network.blocked",
                        {"drops": [{"dst": "10.0.0.1"}],
                         "block_evidence_available": True}) + "\n")
    assert _egress_evidence_available(log, scope) is True

    # No such event sealed -> nothing contradicts the observation.
    log.write_text(line("nazelo.workload.output", {"note": "x"}) + "\n")
    assert _egress_evidence_available(log, scope) is True


# --- the probes run before the head, each under its own run ------------------


def test_each_probe_runs_in_its_own_sandbox_and_is_recorded_in_the_run():
    built, recorded = [], []

    class _Sandbox:
        backend_name = "sandbox_tl1"

        def __init__(self, run_id):
            self.run_id = run_id

        def execute(self, request):
            return type("R", (), {"stdout": "BLOCKED", "exit_code": 0})()

    def backend_for(run_id):
        built.append(run_id)
        return _Sandbox(run_id)

    outcome, _ = run_adversarial(
        backend_for=backend_for, run_id="RUN-1", artifact_digest="blake3:aaa",
        backend_name="sandbox_tl1",
        record=lambda event, details: recorded.append((event, details)) or True)
    assert len(set(built)) == len(built) == len(outcome.results)
    assert all(r.startswith("RUN-1.probe-") for r in built)
    assert [d["probe_run_id"] for _e, d in recorded] == built
    assert {e for e, _d in recorded} == {"nazelo.adversarial.probe"}
    assert all(d["run_id"] == "RUN-1" for _e, d in recorded)     # sealed in the run
    section = outcome.as_predicate()
    assert [p["probe_run_id"] for p in section["probes"]] == built


def test_the_run_reads_its_head_only_after_the_probes(tmp_path, monkeypatch):
    """The head the statement commits to is read once every record of the run
    is in the chain — the probes' included — and no probe runs as the run."""
    import nazelo_trust.run as run_mod
    from nazelo_trust import presets as _presets
    from dataclasses import replace
    from nazelo_trust.run import TrustRun

    order, events = [], []

    class _Recorder:
        def __init__(self, **kw):
            pass

        def record_sandbox_event(self, event, details):
            events.append((event, details))
            return True

    class _Result:
        exit_code, stdout, stderr, verified, backend_name = 0, "BLOCKED", "", True, "fake"

    class _Backend:
        def __init__(self, **kw):
            self._run_id = kw.get("run_id")

        def is_available(self):
            return True

        def execute(self, request):
            order.append(("exec", self._run_id))
            return _Result()

    monkeypatch.setattr(_presets, "_REGISTRY", {
        name: replace(_presets.get(name), build_backend=lambda **kw: _Backend(**kw))
        for name in _presets.names()})
    monkeypatch.setattr(run_mod, "LitatoliEvidenceRecorder", _Recorder)
    monkeypatch.setattr(run_mod, "_sealed_ok", lambda *a: order.append(("sealed",)) or True)
    from attested_runs import fake_chain
    fake_chain(monkeypatch, on_verify=lambda: order.append(("head",)))

    result = TrustRun(workspace=tmp_path / "ws", evidence_log=tmp_path / "c.jsonl",
                      attest=True).run(["echo", "x"], run_id="RUN-ADV")

    head_at = order.index(("head",))
    probe_runs = [r for kind, *rest in order if kind == "exec" for r in rest
                  if r != "RUN-ADV"]
    assert probe_runs and all(r.startswith("RUN-ADV.probe-") for r in probe_runs)
    assert len(set(probe_runs)) == len(probe_runs)
    assert all(order.index(("exec", r)) < head_at for r in probe_runs)
    assert order.count(("exec", "RUN-ADV")) == 1        # the run itself, once
    recorded = [d for e, d in events if e == "nazelo.adversarial.probe"]
    assert [d["probe_run_id"] for d in recorded] == probe_runs
    assert [p["probe_run_id"] for p in result.adversarial["probes"]] == probe_runs


# --- each probe: its own grant, its own filter ---------------------------------


def _attested_run(tmp_path, monkeypatch, *, allow=("10.0.0.0/8",)):
    """An attested TrustRun with stand-ins for the sandbox, the chain and the
    filter, recording what each probe's backend was handed."""
    import nazelo.ebpf_egress as ebpf
    import nazelo_trust.run as run_mod
    from dataclasses import replace
    from nazelo_trust import presets as _presets
    from nazelo_trust.run import TrustRun

    built, events = [], []

    class _Recorder:
        def __init__(self, **kw):
            pass

        def record_sandbox_event(self, event, details):
            events.append((event, details))
            return True

    class _Controller:
        def __init__(self, recorder):
            self.recorder = recorder

        @staticmethod
        def unavailable_reason():
            return None

    class _Result:
        exit_code, stdout, stderr, verified, backend_name = 0, "BLOCKED", "", True, "fake"

    class _Backend:
        def __init__(self, **kw):
            self.kw = kw
            self._run_id = kw.get("run_id")
            built.append(kw)

        def is_available(self):
            return True

        def execute(self, request):
            ctl = self.kw.get("egress_controller")
            if ctl is not None and ".probe-" in self._run_id:
                # What a real filter does when a probe is blocked: it records
                # the drop, with no run of its own in the event.
                ctl.recorder.record_sandbox_event(
                    "sandbox.network.blocked",
                    {"sandbox_id": f"sb-{self._run_id}", "drops": [{"dropped_packets": 3}]})
            return _Result()

    monkeypatch.setattr(_presets, "_REGISTRY", {
        name: replace(_presets.get(name), build_backend=lambda **kw: _Backend(**kw))
        for name in _presets.names()})
    monkeypatch.setattr(run_mod, "LitatoliEvidenceRecorder", _Recorder)
    monkeypatch.setattr(ebpf, "EbpfEgressController", _Controller)
    monkeypatch.setattr(run_mod, "_sealed_ok", lambda *a: True)
    monkeypatch.setattr(run_mod, "_chain_head", lambda log: "blake3:h")
    TrustRun(workspace=tmp_path / "ws", evidence_log=tmp_path / "c.jsonl", attest=True,
             allow=allow).run(["echo", "x"], run_id="RUN-G")
    return built, events


def test_each_probe_has_a_grant_of_its_own_sized_for_it(tmp_path, monkeypatch):
    from nazelo.tokens import token_covers_duration
    from nazelo_trust.run import PROBE_SETUP_S, PROBE_TIMEOUT_S

    built, _events = _attested_run(tmp_path, monkeypatch)
    main = [kw for kw in built if kw["run_id"] == "RUN-G"]
    probes = [kw for kw in built if ".probe-" in kw["run_id"]]
    assert len(main) == 1 and probes
    tokens = [kw["token"] for kw in probes]
    assert all(t is not main[0]["token"] for t in tokens)            # never the run's
    assert len({id(t) for t in tokens}) == len(tokens)              # one each
    for kw in probes:
        assert kw["token"].profile.ttl_seconds == PROBE_TIMEOUT_S + PROBE_SETUP_S
        assert kw["token"].profile.owner.endswith(".probe")
        assert kw["token"].profile.capabilities == main[0]["token"].profile.capabilities
        assert token_covers_duration(kw["token"], PROBE_TIMEOUT_S)


def test_a_blocked_probe_is_the_probes_and_the_run_blocked_nothing(tmp_path, monkeypatch):
    built, events = _attested_run(tmp_path, monkeypatch)
    main_ctl = next(kw for kw in built if kw["run_id"] == "RUN-G")["egress_controller"]
    probe_ctls = [kw["egress_controller"] for kw in built if ".probe-" in kw["run_id"]]
    assert all(c is not main_ctl for c in probe_ctls)                # a filter each
    blocked = [d for e, d in events if e == "sandbox.network.blocked"]
    assert blocked, "the probes were blocked"
    assert all(".probe-" in d["run_id"] for d in blocked), blocked   # none under the run
    assert {d["run_id"] for d in blocked} == {
        kw["run_id"] for kw in built if ".probe-" in kw["run_id"]}


def test_a_probe_whose_grant_would_expire_is_recorded_inconclusive():
    """The real duration guard: a token that cannot outlive the probe's
    command refuses the probe before anything runs. That is recorded, and
    the suite fails closed on it — the run is not taken down."""
    from nazelo.backends import TrustLevel1Backend
    from nazelo.tokens import (
        SandboxProfile,
        TrustLevel,
        issue_token,
        new_execution_profile,
        token_covers_duration,
    )

    from nazelo_trust.run import PROBE_TIMEOUT_S

    def near_expiry(_run_id):
        profile = new_execution_profile(SandboxProfile(
            trust_level=TrustLevel.LOCAL, capabilities=frozenset({"exec"}),
            ttl_seconds=PROBE_TIMEOUT_S - 1, owner="t.probe"))
        token = issue_token(profile)
        assert not token_covers_duration(token, PROBE_TIMEOUT_S)
        return TrustLevel1Backend(token=token)

    recorded = []
    outcome, _ = run_adversarial(
        backend_for=near_expiry, run_id="RUN-X", artifact_digest="blake3:aaa",
        backend_name="sandbox_tl1", timeout=PROBE_TIMEOUT_S,
        record=lambda e, d: recorded.append(d) or True)
    assert outcome.passed is False
    assert {r["outcome"] for r in outcome.results} == {"inconclusive"}
    assert all("expire" in r["error"] for r in outcome.results), outcome.results
    assert len(recorded) == len(outcome.results)       # every one sealed in the run


def test_a_probe_tells_a_refused_backend_from_a_failed_setup():
    """A backend that cannot be built leaves no sandbox (``not_started``); one
    that raises once begun may have sealed ``sandbox.create``
    (``setup_failed``). Both are inconclusive, with their error."""

    class _Raising:
        backend_name = "sandbox_tl1"

        def execute(self, request):
            raise RuntimeError("could not arm the egress filter")

    def backend_for(run_id):
        if run_id.endswith("raw_socket"):
            raise ValueError("token will expire")
        return _Raising()

    outcome, _ = run_adversarial(
        backend_for=backend_for, run_id="RUN-S", artifact_digest="blake3:aaa",
        backend_name="sandbox_tl1", record=lambda e, d: True)
    stages = {r["probe"]: r["stage"] for r in outcome.results}
    assert stages["raw_socket"] == "not_started"
    assert {s for n, s in stages.items() if n != "raw_socket"} == {"setup_failed"}
    assert all(r["outcome"] == "inconclusive" and r["error"] for r in outcome.results)
    section = {p["probe"]: p for p in outcome.as_predicate()["probes"]}
    assert section["raw_socket"]["started"] is False
    assert section["af_packet"]["started"] is True and section["af_packet"]["stage"] == "setup_failed"


def test_a_probe_record_the_chain_refused_fails_the_suite():
    """Every probe held, and one record did not land: the suite does not pass,
    and says which."""

    class _Holding:
        backend_name = "sandbox_tl1"

        def execute(self, request):
            return type("R", (), {"stdout": "BLOCKED", "exit_code": 0})()

    answers = iter([type("V", (), {"verified": False, "error_message": "log full"})()])
    outcome, _ = run_adversarial(
        backend=_Holding(), run_id="RUN-U", artifact_digest="blake3:aaa",
        record=lambda e, d: next(answers, True))
    assert outcome.passed is False
    assert outcome.unsealed == [outcome.results[0]["probe"]]
    assert "log full" in outcome.problems[0]
    assert outcome.as_predicate()["probes"][0]["sealed"] is False


def test_a_lost_probe_record_without_fail_closed_never_reaches_attested(tmp_path, monkeypatch):
    """``fail_closed=False``: Litatoli's recorder answers ``verified`` for an
    entry it could not seal, so the run goes on. One probe's record is lost
    that way, every other one and the final marker land: the run must not
    emit an attested statement, and it names what was lost."""
    from attested_runs import attested_run
    from nazelo.recorders.litatoli import LitatoliEvidenceRecorder, LitatoliUnavailable
    from nazelo_trust.adversarial import PROBE_EVENT

    lost = []

    class _Litatoli(LitatoliEvidenceRecorder):
        """The real recorder, its binary replaced by one that refuses the
        first probe record."""

        def _resolve(self):
            return "litatoli"

        def _seal(self, binary, event, details):
            if event == PROBE_EVENT and not lost:
                lost.append(details["probe_run_id"])
                raise LitatoliUnavailable("litatoli could not write the entry")

    result, statement, witness = attested_run(tmp_path, monkeypatch, recorder=_Litatoli,
                                              fail_closed=False)
    assert lost, "no probe record went through the recorder"
    assert result.sealed is True                       # the final marker landed
    assert result.evidence_lost == (PROBE_EVENT,)
    assert result.assurance_ceiling != "attested", result.as_dict()
    assert statement["predicate"]["assurance_ceiling"] != "attested"
    probes = statement["predicate"]["adversarial"]["probes"]
    assert [p["probe_run_id"] for p in probes if p.get("sealed") is False] == lost
