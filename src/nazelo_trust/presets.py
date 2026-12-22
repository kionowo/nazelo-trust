"""The presets a run can be launched with, and how an extension adds more.

A preset is one named way to run: the isolation profile the workload gets, and
the backend that honours that profile. The four built-in presets isolate with
the base naZelo backends and speak to nothing.

An extension package registers its own. The critical-domain extension registers
one preset per domain, each of which boots a simulated peer — a PLC, an HL7
listener, a FIX gateway — and polices the conversation with it. Those presets
cannot live here: this package is BUSL-1.1 and the critical-domain package is
proprietary, so a hard dependency would make `pip install nazelo-trust` require
a paid package.

**An extension is found, not launched.** It declares an entry point in the
`nazelo_trust.presets` group and this module loads it on first lookup. That is
what removed the extension's own console script: it existed only to guarantee
its import happened before the command parsed `--preset`, which made
`nazelo-trust-critical` a second command doing the same job as the first under
a longer name. Installing the extension now adds its presets to `nazelo-trust`.

Registration is explicit and one-way. A name is claimed once; re-registering it
raises rather than replacing, because a preset that silently changes meaning
would change what an existing command does.
"""

from __future__ import annotations

from dataclasses import dataclass, replace
from typing import Callable, Optional

from nazelo.backends import (
    GVisorExecutionBackend,
    MicroVMExecutionBackend,
    TrustLevel1Backend,
    TrustLevel2Backend,
)
from nazelo.tokens import SandboxProfile, TrustLevel

#: Named in the refusal when a preset is unknown here. A user who asks for
#: `modbus` has not made a typo — they are missing a package.
CRITICAL_EXTENSION = "nazelo-trust-critical"


@dataclass(frozen=True)
class PresetRequest:
    """What the run knows before its profile exists.

    ``added_capabilities`` and ``network_rules`` are the projection: what
    PimaTika decided from the signed permit, or what ``--allow`` asked for. A
    preset must honour them — dropping a rule would run something PimaTika
    allowed under a policy nobody chose.
    """

    added_capabilities: frozenset[str]
    network_rules: tuple
    ttl_seconds: int
    owner: str


@dataclass(frozen=True)
class RunPreset:
    """One named way to run.

    ``build_profile`` returns the SandboxProfile template for this run.
    ``build_backend`` is called with the keyword arguments the run assembles
    (``workspace_path``, ``token``, ``profile``, ``egress_controller``,
    ``evidence_recorder``, ``run_id``, and ``l7_policy`` / ``jaq_tick`` when
    those are in play). A backend that cannot honour one of them must raise,
    not ignore it.
    """

    name: str
    build_profile: Callable[[PresetRequest], SandboxProfile]
    build_backend: Callable[..., object]
    summary: str = ""
    #: The distribution that registered it. Empty for the built-in presets.
    provided_by: str = ""


_REGISTRY: dict[str, RunPreset] = {}


def register(preset: RunPreset) -> None:
    """Claim a preset name. Raises if it is already taken."""
    existing = _REGISTRY.get(preset.name)
    if existing is not None:
        raise ValueError(
            f"preset {preset.name!r} is already registered by "
            f"{existing.provided_by or 'nazelo-trust'}; a preset name means one "
            "thing, so it is claimed once and never replaced."
        )
    _REGISTRY[preset.name] = preset


#: Extensions are loaded once, on the first question asked of the registry.
_DISCOVERED = False

#: The entry-point group an extension declares itself in.
ENTRY_POINT_GROUP = "nazelo_trust.presets"


def discover() -> None:
    """Import every installed extension that declares presets.

    Called before any lookup, once. **An extension that fails to import must not
    take the command with it**: the base presets isolate and speak to nothing,
    which is exactly what someone whose extension is broken still needs. The
    failure surfaces where it matters — `--preset modbus` is then unknown, and
    `unknown_preset_message` says which package carries it.
    """
    global _DISCOVERED
    if _DISCOVERED:
        return
    _DISCOVERED = True
    try:
        from importlib.metadata import entry_points
        found = entry_points(group=ENTRY_POINT_GROUP)
    except Exception:  # pragma: no cover - a metadata backend that cannot read
        return
    for entry in found:
        try:
            loaded = entry.load()
        except Exception:  # pragma: no cover - a broken or unlicensed extension
            continue
        if callable(loaded):
            try:
                loaded()
            except Exception:  # pragma: no cover
                continue


def get(name: str) -> Optional[RunPreset]:
    """The preset, or ``None`` when this install does not know the name."""
    discover()
    return _REGISTRY.get(name)


def names() -> tuple[str, ...]:
    """Every preset this install knows, sorted."""
    discover()
    return tuple(sorted(_REGISTRY))


def all_presets() -> tuple[RunPreset, ...]:
    """Every preset this install knows, sorted by name."""
    return tuple(_REGISTRY[n] for n in names())


def unknown_preset_message(name: str) -> str:
    """Why *name* is refused, and what to do about it.

    Says which presets this install has, then names the package that carries
    the domain presets — because "unknown preset 'modbus'" alone sends someone
    hunting for a typo they did not make.
    """
    known = ", ".join(names())
    line = f"unknown preset {name!r}; this install knows: {known}."
    if any(p.provided_by == CRITICAL_EXTENSION for p in all_presets()):
        return line
    if _extension_is_installed():
        # On the machine and yet not registered — so loading it failed and
        # `discover` swallowed that, deliberately, to keep the base presets
        # working. Say so: the install is broken, and "unknown preset" alone
        # would send someone to reinstall what is already there.
        return line + (
            f" {CRITICAL_EXTENSION} is installed and its presets did not "
            f"register; reinstall it, and check its licence is valid."
        )
    return line + (
        f" Presets that boot a simulated peer for a critical domain "
        f"(industrial, medical, finance, maritime, identity, automotive, "
        f"aerospace, rail, energy) ship with {CRITICAL_EXTENSION}."
    )


def _extension_is_installed() -> bool:
    """Whether the extension is on this machine, without importing it.

    Importing would register its presets, which is what the base commands must
    not do: telling someone to install what they already have is one wrong
    answer, and quietly gaining a paid surface is a worse one.
    """
    from importlib import metadata

    try:
        metadata.version(CRITICAL_EXTENSION)
    except metadata.PackageNotFoundError:
        return False
    return True


def scope_filesystem(profile: SandboxProfile, fs_caps) -> SandboxProfile:
    """The profile with its filesystem grants REPLACED by *fs_caps*.

    A preset grants a filesystem of its own — ``dev`` and ``ci`` the read-write
    workspace. A permit that declares a filesystem section says which paths the
    workload may read and write, and that list is the grant: adding it to the
    preset's left the whole workspace writable under a permit that allowed one
    directory. Every ``fs:`` capability is dropped, whoever added it, and only
    *fs_caps* go back. The other capabilities are untouched.
    """
    kept = {c for c in profile.capabilities if not c.startswith("fs:")}
    return replace(profile, capabilities=frozenset(kept | set(fs_caps)))


# ── The four built-in presets ─────────────────────────────────────────────
# Trust level 4 has a backend but no preset: a microVM run needs a guest kernel
# and a rootfs this package does not ship. The critical extension reaches it.

_BUILT_IN = (
    ("dev", TrustLevel.LOCAL, TrustLevel1Backend,
     frozenset({"exec", "fs:read:workspace", "fs:write:workspace"}),
     "platform-native TL1 sandbox, read-write workspace"),
    ("native", TrustLevel.LOCAL, TrustLevel1Backend,
     frozenset({"exec", "fs:read:workspace"}),
     "platform-native naZelo sandbox, deny-all network, read-only workspace"),
    ("ci", TrustLevel.CONTAINED, TrustLevel2Backend,
     frozenset({"exec", "fs:read:workspace", "fs:write:workspace"}),
     "namespaces + cgroups, read-write workspace"),
    ("untrusted", TrustLevel.ISOLATED, GVisorExecutionBackend,
     frozenset({"exec", "fs:read:workspace"}),
     "gVisor, read-only workspace"),
)

#: Kept so an extension can map a trust level to the base backend that serves
#: it, instead of importing four names and repeating this table.
BACKEND_FOR_TRUST_LEVEL = {
    TrustLevel.LOCAL: TrustLevel1Backend,
    TrustLevel.CONTAINED: TrustLevel2Backend,
    TrustLevel.ISOLATED: GVisorExecutionBackend,
    TrustLevel.HARDENED: MicroVMExecutionBackend,
}


def _built_in_profile(level: TrustLevel, base_caps: frozenset[str]):
    def build(request: PresetRequest) -> SandboxProfile:
        return SandboxProfile(
            trust_level=level,
            capabilities=frozenset(base_caps | request.added_capabilities),
            ttl_seconds=request.ttl_seconds,
            owner=request.owner,
            network_rules=request.network_rules,
        )
    return build


def _built_in_backend(backend_cls):
    def build(**kwargs):
        return backend_cls(**kwargs)
    return build


for _name, _level, _cls, _caps, _summary in _BUILT_IN:
    register(RunPreset(
        name=_name,
        build_profile=_built_in_profile(_level, _caps),
        build_backend=_built_in_backend(_cls),
        summary=_summary,
    ))
