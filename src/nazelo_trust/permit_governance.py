"""Project a permit's declared V2 governance onto naZelo enforcement primitives.

The permit governs the network in v1; V2 governs the other exits, same doctrine
(PimaTika declares/signs, naZelo/the SDK/the proxy enforce, Litatoli seals):

- **declare-model** (filesystem, process, secrets): the signed permit declares the
  allowed set; naZelo projects it into the sandbox's capabilities and the sandbox
  enforces it at creation;
- **decide-model** (service graph, actions): projected into per-service egress
  allow-lists / action-gate contracts, enforced per call.

Every projection is **subset-safe** — it only ever narrows (a path/binary/secret/
target the permit did not name is denied by default). Pure and testable here; the
runtime enforcement (sandbox mounts, seccomp, the action gate) is the privileged
step, deferred like the eBPF egress attach.
"""

from __future__ import annotations

from typing import List, Optional


def _rc(permit: dict) -> dict:
    return permit.get("runtime_capabilities") or {}


# --- filesystem (declare) ----------------------------------------------------


def filesystem_section(permit: dict) -> Optional[dict]:
    return _rc(permit).get("filesystem")


def filesystem_caps(permit: dict) -> List[str]:
    """``fs:read:<path>`` / ``fs:write:<path>`` from the permit. Empty when none."""
    fs = filesystem_section(permit)
    if not fs:
        return []
    caps = [f"fs:read:{r['path']}" for r in (fs.get("read") or []) if r.get("path")]
    caps += [f"fs:write:{r['path']}" for r in (fs.get("write") or []) if r.get("path")]
    return caps


def filesystem_rules(permit: dict) -> dict:
    fs = filesystem_section(permit)
    if not fs:
        return {}
    return {"default_policy": fs.get("default_policy", "DENY"),
            "read": [r.get("path") for r in (fs.get("read") or []) if r.get("path")],
            "write": [r.get("path") for r in (fs.get("write") or []) if r.get("path")]}


# --- process / env (declare) -------------------------------------------------


def process_section(permit: dict) -> Optional[dict]:
    return _rc(permit).get("process")


def process_caps(permit: dict) -> List[str]:
    """naZelo process caps from the permit's process section:

    - ``proc:governed`` — a marker that process/env governance is in force (so the
      backend narrows the env to the declared allow-list, not the operator one);
    - ``proc:no-spawn`` when spawning is forbidden;
    - ``proc:exec:<binary>`` for each allowed binary;
    - ``env:allow:<name>`` for each env var the workload may keep.
    """
    p = process_section(permit)
    if not p:
        return []
    caps: List[str] = ["proc:governed"]
    if not p.get("allow_spawn", False):
        # ``observe_spawn`` selects the ENFORCER-OBSERVED variant (USER_NOTIF
        # supervisor: deny AND record each attempt) over the blind RET_ERRNO
        # deny. Same guarantee — no child is ever created — with sealed evidence.
        caps.append("proc:observe-spawn" if p.get("observe_spawn")
                    else "proc:no-spawn")
    for b in p.get("allowed_binaries") or []:
        caps.append(f"proc:exec:{b}")
    for name in p.get("env_allow") or []:
        caps.append(f"env:allow:{name}")
    return caps


def process_rules(permit: dict) -> dict:
    p = process_section(permit)
    if not p:
        return {}
    return {"default_policy": p.get("default_policy", "DENY"),
            "allowed_binaries": list(p.get("allowed_binaries") or []),
            "env_allow": list(p.get("env_allow") or []),
            "allow_spawn": bool(p.get("allow_spawn", False))}


# --- secrets (declare) -------------------------------------------------------


def secrets_section(permit: dict) -> Optional[dict]:
    return _rc(permit).get("secrets")


def secrets_caps(permit: dict) -> List[str]:
    s = secrets_section(permit)
    if not s:
        return []
    return [f"secret:{ref}" for ref in (s.get("allowed_refs") or []) if ref]


def secrets_rules(permit: dict) -> dict:
    s = secrets_section(permit)
    if not s:
        return {}
    return {"default_policy": s.get("default_policy", "DENY"),
            "allowed_refs": list(s.get("allowed_refs") or [])}


# --- service graph (decide → egress) ----------------------------------------


def service_graph_section(permit: dict) -> Optional[dict]:
    return _rc(permit).get("service_graph")


def has_service_graph(permit: dict) -> bool:
    """Whether the permit declares a service graph — the key, whatever it holds.
    An empty graph is a graph: it gives every service no out-edge."""
    return "service_graph" in _rc(permit)


def service_graph_rules(permit: dict) -> dict:
    if not has_service_graph(permit):
        return {}
    g = service_graph_section(permit) or {}
    return {"edges": [{"from": e.get("from"), "to": e.get("to"),
                       "target": e.get("target")}
                      for e in (g.get("edges") or [])]}


def service_graph_targets(permit: dict) -> List[str]:
    """The egress targets an allowed edge names — projected into the egress
    allow-list so a service reaches only the services the graph permits."""
    g = service_graph_section(permit)
    if not g:
        return []
    return [e["target"] for e in (g.get("edges") or []) if e.get("target")]


# --- action contracts (decide → gate) ---------------------------------------


def action_section(permit: dict) -> Optional[dict]:
    return _rc(permit).get("action_contracts")


def action_rules(permit: dict) -> dict:
    a = action_section(permit)
    if not a:
        return {}
    return {"default_policy": a.get("default_policy", "DENY"),
            "allowed": [{"action_class": c.get("action_class"),
                         "purpose": c.get("purpose"), "hitl": bool(c.get("hitl", False))}
                        for c in (a.get("allowed") or [])]}


def action_classes(permit: dict) -> List[str]:
    """The action classes the workload may invoke; the action gate admits only
    these."""
    a = action_section(permit)
    if not a:
        return []
    return [c["action_class"] for c in (a.get("allowed") or []) if c.get("action_class")]


def hitl_action_classes(permit: dict) -> List[str]:
    """Action classes that additionally require a human-in-the-loop approval."""
    a = action_section(permit)
    if not a:
        return []
    return [c["action_class"] for c in (a.get("allowed") or [])
            if c.get("action_class") and c.get("hitl")]


def build_action_gate(permit: dict, signing_key):
    """Construct the agent-action gate from the permit's declared action contracts,
    so a workload may invoke only the declared classes (HITL where required)."""
    from nazelo.action_gate import ActionClassGate

    return ActionClassGate(
        signing_key=signing_key,
        allowed_classes=frozenset(action_classes(permit)),
        hitl_classes=frozenset(hitl_action_classes(permit)))


def workload_service(permit: dict) -> Optional[str]:
    """This permit's own service identity — used to pick this workload's out-edges
    in the service graph."""
    return (permit.get("workload_identity") or {}).get("service_name")


def service_graph_egress_targets(permit: dict, service: Optional[str] = None) -> List[str]:
    """The egress targets the graph permits FROM ``service`` (defaulting to this
    permit's own service). Subset-safe: a workload gets only ITS OWN out-edges, so
    the graph narrows egress rather than widening it."""
    g = service_graph_section(permit)
    if not g:
        return []
    svc = service or workload_service(permit)
    return [e["target"] for e in (g.get("edges") or [])
            if e.get("from") == svc and e.get("target")]


# --- aggregate ---------------------------------------------------------------


def governance_caps(permit: dict) -> List[str]:
    """All declare-model naZelo caps (filesystem + process + secrets) the sandbox
    should be scoped to. Decide-model domains are enforced per call, not by a
    sandbox capability, so they are not here."""
    return filesystem_caps(permit) + process_caps(permit) + secrets_caps(permit)


# Domains present in a permit, for the run to know which assertions to lift.
def governed_domains(permit: dict) -> List[str]:
    present = []
    if filesystem_section(permit):
        present.append("filesystem")
    if process_section(permit):
        present.append("process")
    if secrets_section(permit):
        present.append("secrets")
    if has_service_graph(permit):
        present.append("service_graph")
    if action_section(permit):
        present.append("actions")
    return present
