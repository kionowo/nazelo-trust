"""JAQ adaptive containment, wired into a run — restrict before kill, with proof.

PimaTika's ``DriftAccumulator`` watches the allowed egress; when behaviour drifts
past its baseline (or an absolute floor), it proposes a containment. This
controller turns the proposal into a signed, time-bound ``Overlay`` that REDUCES
rights (``P_eff = permit ∩ Overlay``), applies it through the enforcer — which seals
``OVERLAY_APPLIED`` into the run's Litatoli chain — and asks naZelo to atomically
re-program the eBPF allow-list to the new effective policy. On expiry the overlay
clears (``OVERLAY_EXPIRED`` sealed) and the base policy is restored.

The apply/expire TRANSITIONS are sealed by PimaTika itself, so an auditor can
replay WHEN the policy tightened and loosened. The atomic eBPF re-attach is the
one privileged step; it is a callback here so the loop is testable, and the real
one lives in the sandbox backend.
"""

from __future__ import annotations

import datetime
import json
from dataclasses import dataclass, field
from typing import Callable, Optional

_TS = "%Y-%m-%dT%H:%M:%SZ"


def restricted_hosts(overlay: dict) -> list:
    """The hosts an overlay restricts, extracted from its ``restricted_targets``
    (URLs or bare hosts). The backend's ``reconfigure`` drops the eBPF allow-rules
    for these — the kernel side of ``permit ∩ Overlay`` for a hard (L2) containment;
    an L1 rate-limit stays enforced in-process by PimaTika."""
    from urllib.parse import urlparse

    hosts = []
    for target in overlay.get("restricted_targets", ()):
        host = urlparse(target).hostname if "://" in target else target
        if host:
            hosts.append(host)
    return hosts


def reduced_rules(base_rules, overlay: dict) -> list:
    """The base allow-list with the overlay's restricted hosts removed — the
    atomic re-attach's new rule set. Reduction only: never adds a rule."""
    blocked = set(restricted_hosts(overlay))
    return [r for r in base_rules if getattr(r, "value", None) not in blocked]


@dataclass(frozen=True)
class DriftBaseline:
    """The absolute floor a workload's egress may not exceed, per target."""
    max_rate_per_min: int
    max_volume_kb_per_min: int
    max_payload_kb: int


def _cap(value) -> Optional[int]:
    """A positive integer cap, or ``None`` when the field carries no useful
    tightening (0 / missing)."""
    try:
        v = int(value)
    except (TypeError, ValueError):
        return None
    return v if v > 0 else None


@dataclass
class JaqController:
    """Drives one run's adaptive containment. ``reconfigure(overlay_or_None)`` is
    the atomic eBPF re-attach — called with the applied overlay, or ``None`` to
    restore the base policy on expiry."""

    enforcer: object                # pimatika.PimatikaEnforcer
    accumulator: object             # pimatika.DriftAccumulator
    baseline: DriftBaseline
    reconfigure: Callable[[Optional[dict]], None] = lambda overlay: None
    overlay_ttl_seconds: int = 300
    signing_key_hex: Optional[str] = None
    #: The run this controller contains. Signed into each overlay, and so into
    #: every OVERLAY_* event PimaTika seals for it: a chain several runs share
    #: then says whose containment each transition was.
    run_id: str = ""
    _seq: int = field(default=0, init=False)
    _active: Optional[dict] = field(default=None, init=False)

    def record(self, target: str, payload_kb: int) -> None:
        """Feed one allowed egress into the drift accumulator."""
        self.accumulator.record_allowed(target, payload_kb)

    def evaluate(self, target: str, *, now: Optional[datetime.datetime] = None
                 ) -> Optional[dict]:
        """Check drift for ``target``; if it drifted, apply a containment overlay
        (sealing ``OVERLAY_APPLIED``) and atomically re-program egress. Returns
        the applied overlay, or ``None`` when nothing drifted."""
        import pimatika

        proposal_json = self.accumulator.check_anomaly(
            target, self.baseline.max_rate_per_min,
            self.baseline.max_volume_kb_per_min, self.baseline.max_payload_kb)
        if not proposal_json:
            return None
        proposal = json.loads(proposal_json)
        overlay = self._build_overlay(proposal, now=now)
        signed = pimatika.sign_overlay_json(json.dumps(overlay), self.signing_key_hex)
        self.enforcer.set_overlay_json(signed)     # PimaTika seals OVERLAY_APPLIED
        self._active = overlay
        self.reconfigure(overlay)                  # atomic eBPF re-attach (permit ∩ Overlay)
        return overlay

    def tick(self, *, now: Optional[datetime.datetime] = None) -> bool:
        """Expire the active overlay if due (sealing ``OVERLAY_EXPIRED``) and
        restore the base policy. Returns ``True`` if it expired one."""
        if self.enforcer.expire_overlay_if_due():
            self._active = None
            self.reconfigure(None)                 # restore the base allow-list
            return True
        return False

    @property
    def active_overlay(self) -> Optional[dict]:
        return self._active

    def _build_overlay(self, proposal: dict, *,
                       now: Optional[datetime.datetime] = None) -> dict:
        now = now or datetime.datetime.now(datetime.timezone.utc)
        self._seq += 1
        expires = (now + datetime.timedelta(seconds=self.overlay_ttl_seconds)).strftime(_TS)
        # Reduce: hold the drifting target to its own recent baseline (the caps
        # the proposal carries), never wider than the permit.
        base = proposal.get("baseline", {})
        return {
            "overlay_id": f"jaq-{self._seq}",
            "expires_at": expires,
            "restricted_targets": [proposal["target"]],
            "max_rate_per_min": _cap(base.get("rate_per_min")),
            "max_payload_kb": _cap(base.get("max_payload_kb")),
            "signature": "",
            "key_id": None,
            "base_permit_digest": self.enforcer.permit_digest,
            **({"run_id": self.run_id} if self.run_id else {}),
        }


def jaq_ebpf_telemetry(egress_controller, sandbox_id: str):
    """A ``jaq_telemetry`` callback that feeds JAQ the ENFORCER's real
    allowed-egress byte counts (the eBPF ``egress_allowed`` map), so drift is
    judged on what the workload actually sent, not on the count of decisions.

    The counter is keyed by destination IP; this maps each IP back to its permit
    target host via the controller's ``resolved_hosts`` so JAQ records against the
    same target names it evaluates. Best-effort: no counter data feeds nothing,
    which leaves the base permit policy fully in force (fail-soft, like all of JAQ).
    """
    def _feed(ctl) -> None:
        try:
            counts = egress_controller.allowed_egress_counts(sandbox_id)  # {ip: bytes}
        except Exception:  # noqa: BLE001 — telemetry is best-effort
            return
        ip_to_host: dict = {}
        report = getattr(egress_controller, "resolved_hosts", None)
        if report:
            try:
                for host, ips in (report(sandbox_id) or {}).items():
                    for ip in ips:
                        ip_to_host[ip] = host
            except Exception:  # noqa: BLE001
                pass
        for ip, nbytes in counts.items():
            target = ip_to_host.get(ip, ip)
            ctl.record(target, max(1, nbytes // 1024))

    return _feed
