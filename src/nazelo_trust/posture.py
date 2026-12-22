"""Workload-scoped isolation posture — captured, sealed, and (with an adversarial
proof + an external witness) the path to the Attested class.

The distinction the guarantee rests on: the capabilities and namespaces that
matter are the WORKLOAD's, not the harness's. On the TL1 backend the SETUP
process holds ``CAP_SYS_ADMIN`` to build the per-run network namespace; the
workload must hold none. This records both, **separately**, so a verifier is
never told a setup privilege was the workload's — which is exactly why MicroVM,
where the boundary is the VM and setup privilege does not leak in, is the
Attested-grade profile.

A ``posture.isolation`` assertion is the DECLARED configuration the enforcer
applied (Enforced: the enforcer set it). It becomes Attested-grade only when a
``posture.adversarial`` proof (see :mod:`nazelo_trust.adversarial`) shows the
configuration actually holds, and an external witness anchors the run.
"""

from __future__ import annotations

import json as _json
from dataclasses import dataclass
from typing import Any, Mapping, Optional, Tuple

from .evidence import (
    Assertion,
    EnforcementStatus,
    ObservationMode,
    SourceIdentity,
    Subject,
    validate,
)

# Backends whose isolation boundary does NOT rest on a privileged host setup
# (the VM is the boundary). Only these can reach the Attested-grade posture.
# "sandbox_tl4" is the real Firecracker/MicroVM backend name (backends.py), and
# "sandbox_ot_v2" the critical-domain one (nazelo-critical's
# FirecrackerOTBackend: a simulated peer beside a Firecracker guest).
# "microvm"/"firecracker" are kept as aliases so a caller using the generic
# name is not silently denied the grade.
ATTESTED_GRADE_BACKENDS = frozenset(
    {"sandbox_tl4", "sandbox_ot_v2", "microvm", "firecracker"})

# Boundary an adversarial probe tests. On a MicroVM only egress/vsock crossings
# and host resources are decisive; a syscall that merely creates a socket in the
# guest is informational. Here, not beside the probes, so a verifier can derive
# the rule without importing the sandbox.
BOUNDARY_SYSCALL = "syscall"
BOUNDARY_EGRESS = "egress"
BOUNDARY_VSOCK = "vsock"
BOUNDARY_HOST = "host"
BOUNDARIES = frozenset({BOUNDARY_SYSCALL, BOUNDARY_EGRESS, BOUNDARY_VSOCK, BOUNDARY_HOST})


def probe_is_decisive(boundary: str, backend_name: str) -> bool:
    """Whether a probe's outcome decides the verdict on this backend.

    MicroVM: only a crossing of the real boundary (egress/vsock) or a host
    resource decides; a socket created in the guest kernel does not. Every other
    backend: a raw/AF_PACKET socket reaches the host network, so all decide."""
    if backend_name in ATTESTED_GRADE_BACKENDS:
        return boundary in (BOUNDARY_EGRESS, BOUNDARY_VSOCK, BOUNDARY_HOST)
    return True


def _canonical_config_digest(config: Mapping[str, Any]) -> str:
    """A stable ``blake3:<hex>`` over the runtime config, keys sorted.

    The digest is of what the config *is*, not how it was serialised: canonical
    JSON with sorted keys, so the same config always yields the same digest.
    """
    import blake3  # local import: only needed when a config is actually sealed

    canonical = _json.dumps(config, sort_keys=True, separators=(",", ":"))
    return "blake3:" + blake3.blake3(canonical.encode("utf-8")).hexdigest()


@dataclass(frozen=True)
class WorkloadPosture:
    backend: str
    # Capabilities the WORKLOAD may hold (target: none).
    workload_capabilities: Tuple[str, ...]
    # Capabilities the HARNESS held to build isolation — declared, never counted
    # as the workload's.
    setup_capabilities: Tuple[str, ...]
    seccomp_profile_digest: Optional[str]
    network_namespace: str  # "per-run" | "loopback-only" | "host"
    interfaces: Tuple[str, ...]
    host_mounts: bool
    docker_socket: bool
    # The ACTUAL runtime config the VMM ran (Firecracker version, rootfs image
    # digest, NIC/TAP, vsock, read-only drives, isolation profile), as sorted
    # (key, value) pairs, plus its digest. None on backends that expose none.
    # A declared value is not evidence of what executed — this is the extracted,
    # digested, sealable config.
    runtime_config: Optional[Tuple[Tuple[str, str], ...]] = None
    runtime_config_digest: Optional[str] = None

    def as_dict(self) -> dict:
        return {
            "backend": self.backend,
            "workload_capabilities": list(self.workload_capabilities),
            "setup_capabilities": list(self.setup_capabilities),
            "seccomp_profile_digest": self.seccomp_profile_digest,
            "network_namespace": self.network_namespace,
            "interfaces": list(self.interfaces),
            "host_mounts": self.host_mounts,
            "docker_socket": self.docker_socket,
            "runtime_config": dict(self.runtime_config) if self.runtime_config else None,
            "runtime_config_digest": self.runtime_config_digest,
        }

    def workload_is_unprivileged(self) -> bool:
        """The workload holds no capabilities and reaches no host resources."""
        return (
            not self.workload_capabilities
            and not self.host_mounts
            and not self.docker_socket
        )


def capture_posture(
    *,
    backend_name: str,
    egress_governed: bool,
    seccomp_profile_digest: Optional[str] = None,
    setup_capabilities: Tuple[str, ...] = (),
    runtime_config: Optional[Mapping[str, Any]] = None,
) -> WorkloadPosture:
    """Assemble the posture the sandbox enforced, from what the backend configured.

    Honest and conservative: this DECLARES the configured posture (the enforcer
    set it). Whether it actually holds is proven by the adversarial suite, not
    asserted here. ``setup_capabilities`` is passed in by the caller (which knows
    whether, e.g., a per-run netns needed CAP_SYS_ADMIN) and is kept distinct
    from the workload's.

    ``runtime_config`` is the ACTUAL configuration the backend ran (Firecracker
    version, rootfs image digest, NIC/TAP, vsock, read-only drives, isolation
    profile). When the backend provides it, it is normalised to sorted string
    pairs and digested, so the attestation seals what executed — not what was
    intended.
    """
    rc_pairs: Optional[Tuple[Tuple[str, str], ...]] = None
    rc_digest: Optional[str] = None
    if runtime_config:
        rc_pairs = tuple(sorted((str(k), str(v)) for k, v in runtime_config.items()))
        rc_digest = _canonical_config_digest({k: v for k, v in rc_pairs})
    native = backend_name in {"sandbox_macos_seatbelt", "sandbox_windows_appcontainer"}
    return WorkloadPosture(
        backend=backend_name,
        workload_capabilities=(),  # the sandbox drops all workload caps
        setup_capabilities=tuple(setup_capabilities),
        seccomp_profile_digest=seccomp_profile_digest,
        network_namespace=("host-deny-all" if native else
                           "per-run" if egress_governed else "loopback-only"),
        interfaces=() if native else (("lo", "veth0") if egress_governed else ("lo",)),
        host_mounts=native,
        docker_socket=False,
        runtime_config=rc_pairs,
        runtime_config_digest=rc_digest,
    )


def posture_assertion(
    *,
    run_id: str,
    artifact_digest: Optional[str],
    posture: WorkloadPosture,
) -> Assertion:
    """A ``posture.isolation`` Enforced assertion carrying the declared posture.

    completeness_scope names exactly what it covers, so a verifier never reads it
    as more than the enforcer configured.
    """
    return validate(Assertion(
        assertion_type="posture.isolation",
        version=1,
        subject=Subject(run_id=run_id, artifact_digest=artifact_digest),
        source_identity=SourceIdentity(component="nazelo"),
        observation_mode=ObservationMode.ENFORCED,
        completeness_scope=(
            "the isolation configuration the enforcer applied to the workload "
            "(capabilities, seccomp, namespace, interfaces, mounts) — proof that "
            "it holds is the paired posture.adversarial assertion"
        ),
        enforcement_status=EnforcementStatus.ENFORCED,
    ))


def posture_runtime_config_assertion(
    *,
    run_id: str,
    artifact_digest: Optional[str],
    posture: WorkloadPosture,
) -> Optional[Assertion]:
    """A ``posture.runtime_config`` Enforced assertion sealing the digest of the
    ACTUAL config the VMM ran — or ``None`` if the backend exposed none.

    "The VMM was configured to isolate" is not proof; the digest of the config
    that really executed is. The digest travels as ``config_digest`` so a
    verifier can pin the exact Firecracker version, rootfs image, NIC, vsock and
    read-only-drive set the run used, not the ones it was meant to use.
    """
    if not posture.runtime_config_digest:
        return None
    keys = ", ".join(k for k, _ in (posture.runtime_config or ()))
    return validate(Assertion(
        assertion_type="posture.runtime_config",
        version=1,
        subject=Subject(run_id=run_id, artifact_digest=artifact_digest),
        source_identity=SourceIdentity(component="nazelo"),
        observation_mode=ObservationMode.ENFORCED,
        completeness_scope=(
            "the digest of the actual VMM runtime configuration the backend ran "
            f"({keys})"
        ),
        enforcement_status=EnforcementStatus.ENFORCED,
        config_digest=posture.runtime_config_digest,
    ))
