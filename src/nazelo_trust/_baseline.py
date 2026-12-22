"""What a run needs, as data — and what is actually installed.

`nazelo-trust doctor` reads both: the prerequisites to say what is missing, and
the installed versions to say what it is speaking to.

This file used to carry a frozen "validated on" sentence and the four
component SHAs that baseline pinned. Nothing read
the SHAs, and every one of them was wrong within days. A claim with no
mechanism decays silently, which is the one thing a product about evidence must
not print at a customer. What replaces it is read at runtime and cannot go
stale.
"""
from __future__ import annotations

#: The engines a composition is made of, in the order a reader meets them.
COMPONENT_PACKAGES = ("nazelo-trust", "nazelo", "pimatika")

#: Reported too when installed. An extension changes what the presets mean, so
#: a report that named only the three engines would describe a different run
#: from the one that happened.
OPTIONAL_PACKAGES = ("nazelo-trust-critical", "nazelo-critical")


def versions() -> dict:
    """The installed version of each component, or None where absent.

    Absent is a real answer here: `doctor` exists to report a stack that is not
    all present, so a missing engine must be nameable rather than an exception.
    """
    from importlib import metadata

    out: dict = {}
    for name in COMPONENT_PACKAGES:
        try:
            out[name] = metadata.version(name)
        except metadata.PackageNotFoundError:
            out[name] = None
    for name in OPTIONAL_PACKAGES:
        try:
            out[name] = metadata.version(name)
        except metadata.PackageNotFoundError:
            pass  # absent by choice, not a gap to report
    return out


# What a real (three-brick, enforcing) run needs. `nazelo-trust run` without a permit
# and without egress needs only the Python packages + the litatoli binary.
PREREQUISITES = {
    "python_pkg": ["nazelo", "pimatika", "yaml"],          # importable
    "binaries": ["litatoli"],                            # on PATH / $NAZELO_TRUST_LITATOLI_BINARY
    "binaries_for_permit": ["pimatika-cli"],                # to sign a permit
    "ebpf_tools": ["bpftool", "tc", "clang", "nsenter"], # for egress enforcement
    "keys": ["LITATOLI signing.key", "LITATOLI ed25519.key"],
    "privilege": "root or passwordless sudo (per-run network namespace needs CAP_SYS_ADMIN)",
    "kernel_validated": "6.6.87.2-microsoft-standard-WSL2 (any Linux kernel with eBPF + tc clsact)",
}
