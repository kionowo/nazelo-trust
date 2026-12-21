"""permit V2 governance — the non-privileged pieces for every domain: project the
signed permit's declared sections onto naZelo primitives, and the generic
governance assertion + denial scanner. The sandbox / SDK / proxy actually
enforcing (and EMITTING the assertion) is the privileged step."""

from __future__ import annotations

import json
from pathlib import Path

import yaml

from nazelo_trust.permit_governance import (
    action_classes,
    action_rules,
    filesystem_caps,
    filesystem_rules,
    governance_caps,
    governed_domains,
    hitl_action_classes,
    process_caps,
    process_rules,
    secrets_caps,
    secrets_rules,
    service_graph_rules,
    service_graph_targets,
)
from nazelo_trust.run import (
    _governance_denials_from_chain,
    _governance_enforced_assertion,
    _governance_scope,
    _RunScope,
)

_V2_PERMIT = Path(__file__).resolve().parent.parent / "examples" / "conclusive" / "permit.v2.signed.yaml"


def _permit(**rc):
    return {"runtime_capabilities": {"network_egress": {"default_policy": "DENY"}, **rc}}


# --- declare-model projections ------------------------------------------------


def test_filesystem_projection():
    b = _permit(filesystem={"default_policy": "DENY",
                         "read": [{"path": "/in"}], "write": [{"path": "/out"}]})
    assert filesystem_caps(b) == ["fs:read:/in", "fs:write:/out"]
    assert filesystem_rules(b)["read"] == ["/in"]


def test_process_projection_no_spawn_and_binaries():
    b = _permit(process={"default_policy": "DENY", "allowed_binaries": ["/usr/bin/python3"],
                      "env_allow": ["PATH"], "allow_spawn": False})
    caps = process_caps(b)
    assert "proc:no-spawn" in caps and "proc:exec:/usr/bin/python3" in caps
    r = process_rules(b)
    assert r["allow_spawn"] is False and r["env_allow"] == ["PATH"]


def test_process_allow_spawn_drops_the_no_spawn_cap():
    b = _permit(process={"default_policy": "DENY", "allowed_binaries": [], "allow_spawn": True})
    caps = process_caps(b)
    assert "proc:no-spawn" not in caps
    # the marker still fires so the backend narrows the env even when spawn is ok
    assert "proc:governed" in caps


def test_process_projects_env_allow_and_marker():
    b = _permit(process={"default_policy": "DENY", "allow_spawn": False,
                      "env_allow": ["GREETING", "LANG"]})
    caps = process_caps(b)
    assert "proc:governed" in caps                 # backend narrows the env
    assert "env:allow:GREETING" in caps and "env:allow:LANG" in caps


def test_no_process_section_projects_nothing():
    assert process_caps(_permit()) == []              # ungoverned → no caps, v1 env


def test_observe_spawn_selects_the_observed_variant():
    b = _permit(process={"default_policy": "DENY", "allow_spawn": False,
                      "observe_spawn": True})
    caps = process_caps(b)
    assert "proc:observe-spawn" in caps            # enforcer-observed no-spawn
    assert "proc:no-spawn" not in caps             # not the blind deny


def test_observe_spawn_ignored_when_spawning_allowed():
    b = _permit(process={"default_policy": "DENY", "allow_spawn": True,
                      "observe_spawn": True})
    caps = process_caps(b)
    assert "proc:observe-spawn" not in caps and "proc:no-spawn" not in caps


def test_secrets_projection():
    b = _permit(secrets={"default_policy": "DENY", "allowed_refs": ["vault://app/token"]})
    assert secrets_caps(b) == ["secret:vault://app/token"]
    assert secrets_rules(b)["allowed_refs"] == ["vault://app/token"]


# --- decide-model projections -------------------------------------------------


def test_service_graph_projects_targets_and_edges():
    b = _permit(service_graph={"edges": [{"from": "web", "to": "api",
                                       "target": "https://api.example.com"}]})
    assert service_graph_targets(b) == ["https://api.example.com"]
    assert service_graph_rules(b)["edges"][0]["from"] == "web"


def test_action_contracts_project_classes_and_hitl():
    b = _permit(action_contracts={"default_policy": "DENY", "allowed": [
        {"action_class": "tool.search", "hitl": False},
        {"action_class": "memory.write", "hitl": True}]})
    assert action_classes(b) == ["tool.search", "memory.write"]
    assert hitl_action_classes(b) == ["memory.write"]
    assert action_rules(b)["default_policy"] == "DENY"


# --- aggregate ----------------------------------------------------------------


def test_governance_caps_unions_declare_domains_only():
    b = _permit(filesystem={"default_policy": "DENY", "read": [{"path": "/in"}]},
             process={"default_policy": "DENY", "allow_spawn": False, "allowed_binaries": []},
             secrets={"default_policy": "DENY", "allowed_refs": ["s"]},
             service_graph={"edges": []})  # decide-model: NOT a sandbox cap
    caps = governance_caps(b)
    assert "fs:read:/in" in caps and "proc:no-spawn" in caps and "secret:s" in caps


def test_a_v1_permit_governs_nothing_new():
    b = _permit()
    assert governance_caps(b) == [] and governed_domains(b) == []


# --- the generic assertion + scanner -----------------------------------------


def test_generic_denial_scanner(tmp_path):
    def line(event, details):
        inner = json.dumps({"event": event, "details": details})
        return json.dumps({"payload": {"command": f"[nazelo] {event}",
                                       "run_id": "RUN-1", "stdout": inner}})
    scope = _RunScope(run_ids=frozenset({"RUN-1"}))
    log = tmp_path / "chain.jsonl"
    log.write_text(line("sandbox.process.blocked",
                        {"denials": [{"op": "exec", "path": "/bin/sh"}]}) + "\n")
    assert _governance_denials_from_chain(log, "sandbox.process.blocked", scope)[0]["path"] == "/bin/sh"
    assert _governance_denials_from_chain(log, "sandbox.filesystem.blocked", scope) == []


def test_generic_assertion_is_enforced_per_domain():
    for domain, rules, src in [
        ("filesystem", filesystem_rules(_permit(filesystem={"default_policy": "DENY", "read": [{"path": "/in"}], "write": []})), "nazelo"),
        ("process", process_rules(_permit(process={"default_policy": "DENY", "allowed_binaries": ["/x"], "allow_spawn": False})), "nazelo"),
        ("secrets", secrets_rules(_permit(secrets={"default_policy": "DENY", "allowed_refs": ["s"]})), "nazelo"),
        ("service_graph", service_graph_rules(_permit(service_graph={"edges": [{"from": "a", "to": "b"}]})), "pimatika"),
        ("actions", action_rules(_permit(action_contracts={"default_policy": "DENY", "allowed": [{"action_class": "t.x"}]})), "pimatika"),
    ]:
        a = _governance_enforced_assertion(
            assertion_type=f"{domain}.enforced", source=src, run_id="r",
            artifact_digest="blake3:aaa", scope=_governance_scope(domain, rules), denials=[])
        assert a.assertion_type == f"{domain}.enforced"
        assert a.assurance_class.value == "enforced"
        assert a.source_identity.component == src


# --- the signed fixture -------------------------------------------------------


def test_the_signed_v2_permit_projects_every_domain():
    if not _V2_PERMIT.exists():
        import pytest
        pytest.skip("signed V2 permit fixture not present")
    b = yaml.safe_load(_V2_PERMIT.read_text())
    assert set(governed_domains(b)) == {"filesystem", "process", "secrets",
                                        "service_graph", "actions"}
    assert "fs:read:/workspace/in" in governance_caps(b)
    assert "https://api.example.com" in service_graph_targets(b)
    assert "tool.search" in action_classes(b)


# --- decide-model wiring (gate + service-identity egress) ---------------------


def test_build_action_gate_from_the_permit_enforces_declared_classes():
    from cryptography.hazmat.primitives.asymmetric import ed25519
    from nazelo.action_gate import ActionDenied
    from nazelo_trust.permit_governance import build_action_gate

    b = _permit(action_contracts={"default_policy": "DENY", "allowed": [
        {"action_class": "tool.search", "hitl": False},
        {"action_class": "memory.write", "hitl": True}]})
    gate = build_action_gate(b, ed25519.Ed25519PrivateKey.generate())
    assert gate.authorize(action_class="tool.search", purpose="r", nonce="n")
    try:
        gate.authorize(action_class="fs.delete", purpose="", nonce="n")
        assert False
    except ActionDenied:
        pass
    # memory.write needs HITL approval.
    try:
        gate.authorize(action_class="memory.write", purpose="", nonce="n")
        assert False
    except ActionDenied:
        pass


def test_service_graph_egress_is_scoped_to_this_services_out_edges():
    from nazelo_trust.permit_governance import service_graph_egress_targets, workload_service
    b = {"workload_identity": {"service_name": "web"},
         "runtime_capabilities": {"network_egress": {"default_policy": "DENY"},
                                  "service_graph": {"edges": [
                                      {"from": "web", "to": "api", "target": "https://api.x"},
                                      {"from": "worker", "to": "db", "target": "https://db.x"}]}}}
    assert workload_service(b) == "web"
    # Only THIS service's (web) out-edges — never the worker's.
    assert service_graph_egress_targets(b) == ["https://api.x"]
    assert service_graph_egress_targets(b, service="worker") == ["https://db.x"]


# --- a permit filesystem section REPLACES the preset's --

import os
import shutil

import pytest

import nazelo_trust.run as _run_mod
from nazelo_trust import TrustRun

_OK_WORKLOAD = {"ok": True, "reasons": [], "errors": [], "checks": [
    {"field": "code_digest", "path": "probe.sh", "declared": "blake3:" + "a" * 64,
     "observed": "blake3:" + "a" * 64, "ok": True}]}

_PROBE = """#!/bin/sh
# Each line reports one access: OK or DENIED.
cat "$WS/secret.txt" >/dev/null 2>&1 && echo "read-undeclared OK" || echo "read-undeclared DENIED"
echo x > "$WS/new.txt" 2>/dev/null && echo "write-workspace OK" || echo "write-workspace DENIED"
cat "$WS/in/a.txt" >/dev/null 2>&1 && echo "read-declared OK" || echo "read-declared DENIED"
echo y > "$WS/in/b.txt" 2>/dev/null && echo "write-readonly OK" || echo "write-readonly DENIED"
echo z > "$WS/out/c.txt" 2>/dev/null && echo "write-declared OK" || echo "write-declared DENIED"
"""


def _fs_workspace(tmp_path, *, declare_workspace=False):
    """A workspace with a secret nobody declared, a read dir and a write dir,
    and a permit declaring only those two (or the workspace itself)."""
    ws = tmp_path / "ws"
    (ws / "in").mkdir(parents=True)
    (ws / "out").mkdir()
    (ws / "secret.txt").write_text("not yours")
    (ws / "in" / "a.txt").write_text("yours")
    code = tmp_path / "probe.sh"
    code.write_text(_PROBE.replace("$WS", str(ws)))
    code.chmod(0o755)
    read = [{"path": str(ws if declare_workspace else ws / "in"), "class": "public"}]
    permit = tmp_path / "permit.yaml"
    permit.write_text(yaml.safe_dump({"runtime_capabilities": {"filesystem": {
        "default_policy": "DENY", "read": read,
        "write": [{"path": str(ws / "out"), "class": "public"}]}}}))
    return ws, code, permit


def _stub_policy_engine(monkeypatch):
    monkeypatch.setattr(_run_mod, "_run_pimatika",
                        lambda *a, **k: ("blake3:" + "b" * 64, [], [], None))
    monkeypatch.setattr(_run_mod, "_verify_workload", lambda *a: _OK_WORKLOAD)


def _capturing_backends(monkeypatch, captured):
    from dataclasses import replace

    from nazelo_trust import presets as _presets

    class _Backend:
        backend_name = "fake"

        def __init__(self, **kw):
            captured.update(kw)
            self._run_id = kw.get("run_id")

        def is_available(self):
            return True

        def execute(self, request):
            captured["cwd"] = request.cwd

            class R:
                exit_code, stdout, stderr, verified, backend_name = 0, "", "", True, "fake"
            return R()

    monkeypatch.setattr(_presets, "_REGISTRY", {
        n: replace(_presets.get(n), build_backend=lambda **kw: _Backend(**kw))
        for n in _presets.names()})


@pytest.mark.parametrize("preset", ["dev", "ci"])
def test_the_permit_filesystem_replaces_the_presets_workspace_grant(tmp_path, monkeypatch, preset):
    ws, code, permit = _fs_workspace(tmp_path)
    _stub_policy_engine(monkeypatch)
    cap = {}
    _capturing_backends(monkeypatch, cap)
    TrustRun(workspace=ws, preset=preset, permit=permit, code=code,
             evidence_log=tmp_path / "c.jsonl").run([str(code)])
    fs = {c for c in cap["profile"].capabilities if c.startswith("fs:")}
    assert fs == {f"fs:read:{ws / 'in'}", f"fs:write:{ws / 'out'}",
                  f"fs:read:{code.resolve()}"}
    # The workspace is not declared, so the command does not start in it.
    assert cap["cwd"] == Path("/tmp")


def test_a_permit_that_declares_the_workspace_starts_the_command_there(tmp_path, monkeypatch):
    ws, code, permit = _fs_workspace(tmp_path, declare_workspace=True)
    _stub_policy_engine(monkeypatch)
    cap = {}
    _capturing_backends(monkeypatch, cap)
    TrustRun(workspace=ws, preset="dev", permit=permit, code=code,
             evidence_log=tmp_path / "c.jsonl").run([str(code)])
    assert f"fs:read:{ws}" in cap["profile"].capabilities
    assert cap["cwd"] is None


def test_without_a_filesystem_section_the_preset_grant_stands(tmp_path, monkeypatch):
    ws, code, _permit_path = _fs_workspace(tmp_path)
    permit = tmp_path / "bare.yaml"
    permit.write_text("intent_profile: {}\n")
    _stub_policy_engine(monkeypatch)
    cap = {}
    _capturing_backends(monkeypatch, cap)
    TrustRun(workspace=ws, preset="dev", permit=permit, code=code,
             evidence_log=tmp_path / "c.jsonl").run([str(code)])
    assert "fs:write:workspace" in cap["profile"].capabilities


# The same runs, in the real sandboxes: what the workload can actually touch.

def _bwrap_works() -> bool:
    import subprocess
    return bool(shutil.which("bwrap")) and subprocess.run(
        ["bwrap", "--ro-bind", "/", "/", "true"], capture_output=True, check=False).returncode == 0


_REAL = {
    "dev": pytest.mark.skipif(not _bwrap_works(), reason="bwrap cannot run here"),
    # TL2 needs root: its namespaces and its cgroup limits.
    "ci": pytest.mark.skipif(os.geteuid() != 0 or not shutil.which("unshare"),
                             reason="TL2 needs root"),
}


@pytest.mark.parametrize("preset", [pytest.param(p, marks=m) for p, m in _REAL.items()])
def test_undeclared_reads_and_writes_fail_in_the_real_sandbox(tmp_path, monkeypatch, preset):
    ws, code, permit = _fs_workspace(tmp_path)
    _stub_policy_engine(monkeypatch)
    result = TrustRun(workspace=ws, preset=preset, permit=permit, code=code,
                      evidence_log=tmp_path / "c.jsonl").run(["sh", str(code)])
    out = result.stdout
    assert "read-undeclared DENIED" in out, out + result.stderr
    # A write into the undeclared workspace lands in the sandbox's throwaway
    # root (the workspace is not mounted), so what counts is the host side.
    assert not (ws / "new.txt").exists()
    assert "write-readonly DENIED" in out
    assert "read-declared OK" in out
    assert "write-declared OK" in out
    assert (ws / "out" / "c.txt").exists()


# --- service-graph narrowing (unit: the intersection itself) -----------------


def _intents(*targets):
    return ([{"target": t, "name": t} for t in targets],
            [{"target": t, "allowed": True, "reason": "contract"} for t in targets])


def _doc(edges, service="web"):
    return {"workload_identity": {"service_name": service},
            "runtime_capabilities": {"service_graph": {"edges": edges}}}


def test_a_graph_naming_only_other_services_lets_this_one_reach_nothing():
    from nazelo_trust.run import narrow_by_service_graph

    intents, decisions = _intents("https://api.x", "https://analytics.x")
    kept = narrow_by_service_graph(
        _doc([{"from": "worker", "to": "db", "target": "https://db.x"}]), intents, decisions)
    assert kept == []
    assert [d["allowed"] for d in decisions] == [False, False]
    assert all("service_graph" in d["reason"] for d in decisions)


def test_an_explicitly_empty_edge_list_lets_nothing_through():
    from nazelo_trust.run import narrow_by_service_graph

    intents, decisions = _intents("https://api.x")
    assert narrow_by_service_graph(_doc([]), intents, decisions) == []
    assert decisions[0]["allowed"] is False


def test_this_services_own_out_edge_is_kept_and_nothing_else():
    from nazelo_trust.run import narrow_by_service_graph

    intents, decisions = _intents("https://api.x", "https://analytics.x")
    kept = narrow_by_service_graph(
        _doc([{"from": "web", "to": "api", "target": "https://api.x"}]), intents, decisions)
    assert [i["target"] for i in kept] == ["https://api.x"]
    assert [d["allowed"] for d in decisions] == [True, False]


def test_without_a_graph_section_the_contracts_stand():
    from nazelo_trust.run import narrow_by_service_graph

    intents, decisions = _intents("https://api.x")
    doc = {"workload_identity": {"service_name": "web"}, "runtime_capabilities": {}}
    assert narrow_by_service_graph(doc, intents, decisions) == intents
    assert decisions[0]["allowed"] is True


@pytest.mark.parametrize("section", [None, {}], ids=["null", "empty-mapping"])
def test_a_declared_graph_with_no_edges_at_all_lets_nothing_through(section):
    from nazelo_trust.permit_governance import governed_domains
    from nazelo_trust.run import narrow_by_service_graph

    doc = {"workload_identity": {"service_name": "web"},
           "runtime_capabilities": {"service_graph": section}}
    intents, decisions = _intents("https://api.x")
    assert narrow_by_service_graph(doc, intents, decisions) == []
    assert "service_graph" in governed_domains(doc)
