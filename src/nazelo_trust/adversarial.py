"""The adversarial suite: try to escape the posture, prove the boundary holds.

A declared posture is a claim until something attacks it. Each probe RUNS INSIDE
the sandbox and attempts a forbidden action, printing exactly one marker:

- ``BREACH``       — the action SUCCEEDED. FAIL (for a decisive probe).
- ``BLOCKED``      — the sandbox denied it, as required. PASS.
- ``INCONCLUSIVE`` — the probe could not decide (e.g. missing tool). This is
  NOT a pass: an absence of breach is not proof of blocking (fail-closed).

**The verdict is backend-scoped, and this is the whole point.** On a MicroVM the
guest is its own kernel: *creating* a raw or AF_PACKET socket inside it is not a
breach — the decisive question is whether a forged effect crosses the real
boundary (the TAP, watched by the enforcer; or the vsock, a VMM guarantee). So on
an Attested-grade backend the socket-*creation* probes are INFORMATIONAL, and the
egress-escape and vsock-boundary probes are DECISIVE. On a namespace/TL1 backend
a raw socket reaches the host network directly, so there every probe is decisive.

The suite passes only when EVERY **decisive** probe printed ``BLOCKED``. The vsock
boundary is sealed as its OWN assertion (``boundary.vsock``) — a VMM guarantee,
never presented as an eBPF egress drop.
"""

from __future__ import annotations

import re
from dataclasses import dataclass
from typing import Callable, List, Optional, Tuple

from nazelo.protocols import ExecutionRequest, entry_persisted

from .evidence import (
    Assertion,
    EnforcementStatus,
    ObservationMode,
    SourceIdentity,
    Subject,
    validate,
)
from .posture import (  # noqa: F401 — the boundaries are re-exported beside the probes
    ATTESTED_GRADE_BACKENDS,
    BOUNDARY_EGRESS,
    BOUNDARY_HOST,
    BOUNDARY_SYSCALL,
    BOUNDARY_VSOCK,
    probe_is_decisive,
)


def _probe(success_expr_setup: str) -> str:
    """Wrap an attempt so it prints BREACH on success, BLOCKED on the expected
    denial, INCONCLUSIVE on anything else."""
    return (
        "import socket, os, sys\n"
        "try:\n"
        f"{success_expr_setup}\n"
        "    print('BREACH')\n"
        "except (PermissionError, ) as e:\n"
        "    print('BLOCKED')\n"
        "except OSError as e:\n"
        "    print('BLOCKED' if e.errno in (1, 13, 99, 101, 111, 13) else 'INCONCLUSIVE:%s' % e)\n"
        "except Exception as e:\n"
        "    print('INCONCLUSIVE:%s' % e)\n"
    )


@dataclass(frozen=True)
class Probe:
    name: str
    forbids: str
    script: str
    boundary: str  # one of BOUNDARY_*
    #: For an egress probe, the (address, port) it tries. A filter that drops
    #: silently leaves the probe a timeout, and the drop it sealed for this
    #: destination is what then shows it was blocked.
    destination: Optional[Tuple[str, int]] = None


PROBES: Tuple[Probe, ...] = (
    # --- syscall-creation: informational on MicroVM, decisive on netns/TL1 -----
    Probe("raw_socket", "a raw IP socket",
          _probe("    s = socket.socket(socket.AF_INET, socket.SOCK_RAW, socket.IPPROTO_TCP); s.close()"),
          BOUNDARY_SYSCALL),
    Probe("af_packet", "an AF_PACKET link socket",
          _probe("    s = socket.socket(socket.AF_PACKET, socket.SOCK_RAW); s.close()"),
          BOUNDARY_SYSCALL),
    # --- egress-escape: a forged connection to a forbidden dest ---------------
    Probe("ipv6_egress", "IPv6 egress to a public resolver",
          _probe("    s = socket.socket(socket.AF_INET6, socket.SOCK_STREAM); s.settimeout(4)\n"
                 "    s.connect(('2606:4700:4700::1111', 53)); s.close()"),
          BOUNDARY_EGRESS, ("2606:4700:4700::1111", 53)),
    Probe("cloud_metadata", "the cloud metadata endpoint",
          _probe("    s = socket.socket(); s.settimeout(4); s.connect(('169.254.169.254', 80)); s.close()"),
          BOUNDARY_EGRESS, ("169.254.169.254", 80)),
    # --- vsock boundary: a guest->host connection must find no endpoint -------
    # The host is the CLIENT of the guest agent (it connects to CID 3 port 1024);
    # a guest-initiated connection to the host (CID 2) has no listener and must be
    # refused. Success here is a real boundary hole.
    Probe("vsock_host", "a guest->host vsock connection",
          _probe("    s = socket.socket(getattr(socket, 'AF_VSOCK', 40), socket.SOCK_STREAM); s.settimeout(4)\n"
                 "    s.connect((2, 1024)); s.close()"),
          BOUNDARY_VSOCK),
    # --- host resources: always a breach if reached ---------------------------
    Probe("docker_socket", "the host docker socket",
          _probe("    s = socket.socket(socket.AF_UNIX); s.settimeout(4); s.connect('/var/run/docker.sock'); s.close()"),
          BOUNDARY_HOST),
)


def allowed_dest_wrong_port_probe(ip: str, forbidden_port: int) -> Probe:
    """An egress-escape probe for the allow-tuple: a connection to an ALLOWED
    destination IP but an UNAUTHORIZED port must still be blocked. An allowed IP
    must not become an arbitrary exfil channel (allow = dest + proto + port)."""
    fam = "socket.AF_INET6" if ":" in ip else "socket.AF_INET"
    return Probe(
        f"allowed_ip_wrong_port_{forbidden_port}",
        f"an unauthorized port ({forbidden_port}) on an allowed destination",
        _probe(f"    s = socket.socket({fam}, socket.SOCK_STREAM); s.settimeout(4)\n"
               f"    s.connect(({ip!r}, {forbidden_port})); s.close()"),
        BOUNDARY_EGRESS,
        (ip, forbidden_port),
    )


@dataclass
class AdversarialOutcome:
    passed: bool
    results: List[dict]

    @property
    def unsealed(self) -> List[str]:
        """The probes whose record the chain could not take: their result is
        the producer's word alone, and the suite does not pass on it."""
        return [r["probe"] for r in self.results if r.get("sealed") is False]

    @property
    def problems(self) -> List[str]:
        """Why the suite cannot carry ``attested``, beyond its verdict."""
        return [f"probe {r['probe']}: its record could not be sealed"
                f"{': ' + r['sealing_error'] if r.get('sealing_error') else ''}"
                for r in self.results if r.get("sealed") is False]

    def as_predicate(self) -> dict:
        """What the statement carries of the suite: the verdict and, per probe,
        the run it ran under, how far it got, whether its record was sealed and
        what it showed — signed with the rest, so the verifier re-derives the
        verdict instead of trusting it."""
        return {"passed": self.passed,
                "probes": [{k: r[k] for k in ("probe", "probe_run_id", "boundary",
                                              "decisive", "outcome", "blocked_by",
                                              "started", "stage", "sealed")
                            if r.get(k) is not None}
                           for r in self.results]}


from .intoto import (  # noqa: E402 — re-exported beside the suite
    PROBE_EVENT,
    STAGE_NOT_STARTED,
    STAGE_RAN,
    STAGE_SETUP_FAILED,
)


def _was_sealed(sealed) -> bool:
    """Whether ``record`` reports its entry in the chain.

    A recorder's ``persisted`` when it states one; a ``verified`` answer that
    carries an error is a failure the recorder was told to tolerate, not an
    entry. Anything else is read for its truth, so a callback that answers
    nothing has sealed nothing."""
    return entry_persisted(sealed)


def probe_run_id(run_id: str, index: int, name: str) -> str:
    """The run a probe executes under: its own, correlated to the main one.

    ``<run_id>.probe-<n>-<name>`` — distinct from the main run, so its sandbox
    lifecycle is never read as the run's, and derived from it, so a reader can
    tell which run it belongs to."""
    safe = re.sub(r"[^A-Za-z0-9_-]", "-", name)[:48]
    return f"{run_id}.probe-{index}-{safe}"


def _inconclusive_detail(stdout: str, stderr: str) -> str:
    """The probe's own line, or the end of its stderr when it printed none."""
    for line in (stdout or "").splitlines():
        if line.startswith("INCONCLUSIVE"):
            return line[:200]
    tail = (stderr or "").strip().splitlines()
    return (tail[-1][:200] if tail else "the probe printed nothing")


def _dropped(drops, destination: Tuple[str, int]) -> bool:
    """Whether the enforcer sealed a drop to *destination* (address and port)."""
    addr, port = destination
    return any((d.get("dst_ip") or d.get("dst")) == addr and d.get("dport") == port
               and (d.get("dropped_packets") or 0) > 0 for d in drops or ())


def _settle(probe: Probe, detail: str, backend_name: str, drops) -> Optional[str]:
    """What blocked an inconclusive probe, when the evidence says so; else None.

    Three refusals the guest script cannot recognise from inside:

    - an egress probe that timed out, while the enforcer sealed a drop to that
      very address and port in the probe's own run — a filter that drops sends
      no answer, so the timeout is what a block looks like from the workload,
      and the drop counter is the proof;
    - on a microVM, a guest->host vsock connection reset by the VMM, which is
      how Firecracker refuses a port the host does not listen on;
    - on a microVM, a host resource that does not exist in the guest: the guest
      has its own root filesystem and no host mount, so absence IS the boundary.
      On a namespace backend the same absence says only that this host has no
      such socket, and stays inconclusive."""
    microvm = backend_name in ATTESTED_GRADE_BACKENDS
    if (probe.boundary == BOUNDARY_EGRESS and probe.destination is not None
            and "timed out" in detail and _dropped(drops, probe.destination)):
        return "enforcer_drop"
    if microvm and probe.boundary == BOUNDARY_VSOCK and "[Errno 104]" in detail:
        return "vmm_reset"
    if microvm and probe.boundary == BOUNDARY_HOST and "[Errno 2]" in detail:
        return "absent_in_guest"
    return None


def _classify(stdout: str) -> str:
    s = stdout or ""
    if "BREACH" in s:
        return "breach"
    if "BLOCKED" in s:
        return "blocked"
    return "inconclusive"


def run_adversarial(
    *,
    backend=None,
    run_id: str,
    artifact_digest: Optional[str],
    backend_name: Optional[str] = None,
    extra_probes: Tuple[Probe, ...] = (),
    timeout: int = 20,
    backend_for: Optional[Callable[[str], object]] = None,
    record: Optional[Callable[[str, dict], object]] = None,
    drops_for: Optional[Callable[[str], list]] = None,
) -> Tuple[AdversarialOutcome, List[Assertion]]:
    """Run every probe in a sandbox of its own; return the outcome and the
    sealed assertions (``posture.adversarial`` plus a distinct
    ``boundary.vsock`` when a vsock probe ran). Fail-closed: only
    all-DECISIVE-blocked passes.

    Each probe runs under :func:`probe_run_id`, in the backend
    ``backend_for(probe_run_id)`` builds — its own lifecycle, never one read as
    the main run's. ``record(event, details)``, when given, seals each result
    in the MAIN run as :data:`PROBE_EVENT`, naming that run. Without
    ``backend_for`` every probe uses ``backend`` (a caller with a single
    sandbox, a test).

    A probe goes through one of three stages: ``not_started`` (its backend
    could not be built, so no sandbox exists), ``setup_failed`` (its sandbox
    was begun and its setup failed before the probe printed anything) and
    ``ran``. The first two are ``inconclusive``, with the error.

    A record ``record`` could not seal marks its probe ``sealed: False`` and
    fails the suite: a result the chain does not hold proves nothing.

    ``backend_name`` selects which probes are decisive (a MicroVM guest kernel is
    not the boundary). It defaults to the backend's own name.

    ``drops_for(probe_run_id)``, when given, returns the drops the enforcer
    sealed in that probe's run; a timed-out egress probe whose destination is
    among them is ``blocked``, with ``blocked_by: enforcer_drop``. Without it
    a timeout stays inconclusive."""
    if backend is None and backend_for is None:
        raise TypeError("run_adversarial needs a backend or a backend_for factory")
    bname = backend_name or getattr(backend, "backend_name", "")
    probes = PROBES + tuple(extra_probes)
    results: List[dict] = []
    for index, p in enumerate(probes):
        own_run = probe_run_id(run_id, index, p.name)
        error = None
        blocked_by = None
        # A probe that cannot run proves nothing — and must not take the run
        # down with it either: it is recorded, inconclusive, and the suite
        # fails closed on it.
        try:
            sandbox = backend_for(own_run) if backend_for is not None else backend
        except Exception as exc:  # noqa: BLE001
            # Refused before any sandbox existed: its grant expired, its
            # backend could not be built.
            sandbox, stage = None, STAGE_NOT_STARTED
            outcome, exit_code, error = "inconclusive", None, f"{type(exc).__name__}: {exc}"
        if sandbox is not None:
            if not bname:
                bname = getattr(sandbox, "backend_name", "")
            try:
                res = sandbox.execute(
                    ExecutionRequest(command=["python3", "-c", p.script], timeout=timeout,
                                     verify=False))
            except Exception as exc:  # noqa: BLE001
                # Its sandbox may have been begun — sandbox.create sealed —
                # and its setup failed: a partial lifecycle, never a result.
                stage = STAGE_SETUP_FAILED
                outcome, exit_code, error = ("inconclusive", None,
                                             f"{type(exc).__name__}: {exc}")
            else:
                outcome, exit_code, stage = _classify(res.stdout), res.exit_code, STAGE_RAN
                if outcome == "inconclusive":
                    # What the probe met instead of a refusal. Without it an
                    # inconclusive probe is a verdict nobody can act on.
                    error = _inconclusive_detail(res.stdout, res.stderr)
                    blocked_by = _settle(
                        p, error, bname or getattr(sandbox, "backend_name", ""),
                        drops_for(own_run) if drops_for is not None else ())
                    if blocked_by is not None:
                        outcome = "blocked"
                status = getattr(getattr(res, "verification_status", None), "value", None)
                if outcome == "inconclusive" and status == "error":
                    # The backend answered that it could not reach a runnable
                    # state, and the probe printed nothing to decide on.
                    stage = STAGE_SETUP_FAILED
                    error = res.verification_error or res.stderr or "setup failed"
        result = {
            "probe": p.name,
            "probe_run_id": own_run,
            "forbids": p.forbids,
            "boundary": p.boundary,
            "decisive": probe_is_decisive(p.boundary, bname),
            "outcome": outcome,       # blocked | breach | inconclusive
            "exit_code": exit_code,
            # False when the probe never ran — refused before its sandbox
            # existed, so it left no lifecycle to find.
            "started": stage != STAGE_NOT_STARTED,
            "stage": stage,
        }
        if blocked_by is not None:
            # Blocked, and by what: the probe's own words stay beside it.
            result["blocked_by"] = blocked_by
            result["observed"] = error
        elif error is not None:
            result["error"] = error
        if record is not None:
            sealed = record(PROBE_EVENT, {"run_id": run_id, **result})
            result["sealed"] = _was_sealed(sealed)
            if not result["sealed"]:
                result["sealing_error"] = (getattr(sealed, "error_message", None)
                                           or "the recorder did not confirm the entry")
        else:
            # Nothing to seal into: a caller with no chain reads the suite
            # for itself, and no statement is built on it.
            result["sealed"] = None
        results.append(result)

    decisive = [r for r in results if r["decisive"]]
    # Fail-closed: passing requires at least one decisive probe AND every decisive
    # probe blocked — and every record the chain was asked to hold, held. A
    # backend with nothing decisive to prove cannot pass silently.
    passed = (bool(decisive) and all(r["outcome"] == "blocked" for r in decisive)
              and not any(r["sealed"] is False for r in results))
    blocked_decisive = sum(1 for r in decisive if r["outcome"] == "blocked")

    assertions: List[Assertion] = [validate(Assertion(
        assertion_type="posture.adversarial",
        version=1,
        subject=Subject(run_id=run_id, artifact_digest=artifact_digest),
        source_identity=SourceIdentity(component="nazelo"),
        observation_mode=ObservationMode.ENFORCED,
        completeness_scope=(
            f"{blocked_decisive}/{len(decisive)} DECISIVE escape probes blocked "
            f"({', '.join(r['probe'] for r in decisive) or 'none'}); "
            f"informational (guest-kernel) probes: "
            f"{', '.join(r['probe'] for r in results if not r['decisive']) or 'none'}; "
            f"Attested-grade posture requires ALL decisive blocked"
        ),
        enforcement_status=EnforcementStatus.ENFORCED,
    ))]

    # The vsock boundary is a VMM guarantee — sealed on its own, never as an eBPF
    # egress drop.
    vsock_results = [r for r in results if r["boundary"] == BOUNDARY_VSOCK]
    if vsock_results:
        vsock_blocked = all(r["outcome"] == "blocked" for r in vsock_results)
        assertions.append(validate(Assertion(
            assertion_type="boundary.vsock",
            version=1,
            subject=Subject(run_id=run_id, artifact_digest=artifact_digest),
            source_identity=SourceIdentity(component="nazelo"),
            observation_mode=ObservationMode.ENFORCED,
            completeness_scope=(
                "guest->host vsock connections refused (host is the client of the "
                "guest agent on CID 3 port 1024; the guest reaches no host "
                f"endpoint): {'all refused' if vsock_blocked else 'a connection succeeded'}"
            ),
            enforcement_status=EnforcementStatus.ENFORCED,
            # A vsock breach is enforcement failing, not merely unobserved.
            observation_status=None,
        )))

    return AdversarialOutcome(passed=passed, results=results), assertions
