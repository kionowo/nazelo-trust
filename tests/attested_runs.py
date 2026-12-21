"""A run asked to attest, end to end, with everything but the chain faked:
shared by the verifier's and the attested phase's tests."""

from __future__ import annotations

from witnesses import RemoteWitness


def fake_chain(monkeypatch, *, head="blake3:h", on_verify=None):
    """Stand in for the chain a faked recorder never wrote: the run's anchor is
    found, and litatoli's verification of the chain holds with *head* as the
    run's last record. *on_verify*, when given, is called as it is checked."""
    import nazelo_trust.run as run_mod

    def verify(*_a, **_k):
        if on_verify is not None:
            on_verify()
        return run_mod._ChainCheck(
            ok=True, head=head, span={"first_seq": 1, "first_entry": "blake3:first",
                                      "last_seq": 9},
            verified_seqs=frozenset(), first_seq=1)

    monkeypatch.setattr(run_mod, "_run_anchor", lambda *a, **k: {
        "first": {"seq": 1, "entry": "blake3:first"},
        "started": {"seq": 2, "entry": "blake3:started"}})
    monkeypatch.setattr(run_mod, "_verify_run_chain", verify)


def attested_run(tmp_path, monkeypatch, seal=lambda event, details: True, recorder=None,
                 fail_closed=True):
    """`TrustRun.run` asked to attest: a microVM backend whose probes all
    hold, a permit-verified workload, governed egress, and an independent
    witness (a registry the customer runs, its own key). *seal* answers each
    record; the chain's final seal always succeeds. *recorder*, when given,
    is the recorder class the run builds in place of Litatoli's, and
    *fail_closed* is the run's own setting. Returns the result, the statement
    written and the witness."""
    import json as _json
    from dataclasses import replace

    import nazelo.ebpf_egress as ebpf
    import nazelo_trust.run as run_mod
    from nazelo_trust import presets as _presets
    from nazelo_trust.run import TrustRun

    class _Recorder:
        def __init__(self, **kw):
            pass

        def record_sandbox_event(self, event, details):
            return seal(event, details)

    class _Controller:
        def __init__(self, recorder):
            self.recorder = recorder

        @staticmethod
        def unavailable_reason():
            return None

    class _Result:
        exit_code, stdout, stderr, verified = 0, "BLOCKED", "", True
        backend_name = "sandbox_tl4"
        runtime_config = None

    class _Backend:
        def __init__(self, **kw):
            self._run_id = kw.get("run_id")

        def is_available(self):
            return True

        def execute(self, request):
            return _Result()

    def fake_pimatika(permit, run_id, log, key, probes, audit=True, permit_yaml=None, record=None):
        from nazelo.network_rules import NetworkRule
        return "blake3:" + "be" * 32, [], [NetworkRule.allow_cidr("10.0.0.0/8")], None

    monkeypatch.setattr(_presets, "_REGISTRY", {
        name: replace(_presets.get(name), build_backend=lambda **kw: _Backend(**kw))
        for name in _presets.names()})
    monkeypatch.setattr(run_mod, "LitatoliEvidenceRecorder", recorder or _Recorder)
    monkeypatch.setattr(ebpf, "EbpfEgressController", _Controller)
    monkeypatch.setattr(run_mod, "_run_pimatika", fake_pimatika)
    monkeypatch.setattr(run_mod, "_verify_workload", lambda *a, **k: {
        "ok": True, "errors": [], "reasons": [],
        "checks": [{"field": "code_digest", "observed": "blake3:" + "cd" * 32, "ok": True}]})
    fake_chain(monkeypatch, head="blake3:" + "aa" * 32)

    permit = tmp_path / "permit.yaml"
    permit.write_text("workload_identity: {service_name: web}\n", encoding="utf-8")
    code = tmp_path / "workload.py"
    code.write_text("print(1)\n", encoding="utf-8")
    witness = RemoteWitness(witness_id="customer-registry")
    out = tmp_path / "att.json"

    result = TrustRun(workspace=tmp_path / "ws", evidence_log=tmp_path / "c.jsonl", permit=permit,
                      code=code, attest=True, witness=witness,
                      intoto_out=out, fail_closed=fail_closed).run(["echo", "x"], run_id="RUN-ATT")
    return result, _json.loads(out.read_text(encoding="utf-8")), witness
