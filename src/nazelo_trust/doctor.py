"""`nazelo-trust doctor` — a preflight for the integration stack.

The single biggest friction is not the code, it is the setup: is the litatoli
binary here, are its keys configured, is pimatika-cli built, are the eBPF tools
installed, is there enough privilege for a network namespace? This checks all of
it and reports which capabilities are READY and, for the rest, exactly what is
missing — so a new user (or a CI job) gets one honest answer instead of a
half-run that fails deep inside.

Capabilities, cumulative:
  isolate   — run a command in a naZelo sandbox
  seal      — seal the run into a signed Litatoli chain
  egress    — enforce (and observe) network egress with the eBPF filter
  permit       — the full three-brick path: PimaTika decides from a signed permit
"""
from __future__ import annotations

import os
import shutil
import subprocess
from dataclasses import dataclass
from pathlib import Path

# Which checks gate which capability.
CAPABILITIES = ["isolate", "seal", "egress", "permit"]


@dataclass
class Check:
    name: str
    ok: bool
    capability: str
    detail: str


def _import_ok(module: str):
    try:
        __import__(module)
        return True, "importable"
    except Exception as exc:  # noqa: BLE001 — report, don't raise
        return False, f"{type(exc).__name__}: {exc}"


def _litatoli_binary():
    return (
        os.environ.get("NAZELO_TRUST_LITATOLI_BINARY")
        or os.environ.get("LITATOLI_BINARY")
        or shutil.which("litatoli")
    )


def _is_hex_key(value: str) -> bool:
    return len(value) == 64 and all(c in "0123456789abcdefABCDEF" for c in value)


def _key(file_envs, value_envs, default_rel):
    """Where the key is configured, as litatoli resolves it: a value in
    *value_envs* (64 hex), a file named by *file_envs*, the default file.

    ``LITATOLI_SIGNING_KEY`` holds the key itself. It was read as a path, so a
    correctly configured key was reported missing and Seal blocked."""
    for env in value_envs:
        val = os.environ.get(env)
        if val and _is_hex_key(val.strip()):
            return f"${env} (a key value)"
    for env in file_envs:
        val = os.environ.get(env)
        if val and Path(val).exists():
            return val
    home = Path.home() / ".config" / "litatoli" / default_rel
    return str(home) if home.exists() else None


def _run(argv, timeout=15):
    """``(returncode, stdout, stderr)``; ``(None, "", reason)`` when it cannot run."""
    try:
        proc = subprocess.run(argv, capture_output=True, text=True, timeout=timeout)
    except (OSError, subprocess.SubprocessError) as exc:
        return None, "", f"{type(exc).__name__}: {exc}"
    return proc.returncode, proc.stdout or "", proc.stderr or ""


def _litatoli_check(binary):
    """Whether *binary* is litatoli, by running it. Existing is not enough:
    ``NAZELO_TRUST_LITATOLI_BINARY=/usr/bin/false`` passed, and some ``false``
    builds even answer ``--version``. litatoli's help names ``verify-chain``,
    the subcommand every run depends on."""
    if not binary:
        return False, "not on PATH / $NAZELO_TRUST_LITATOLI_BINARY — nothing seals"
    rc, out, err = _run([binary, "--help"])
    if rc == 0 and "verify-chain" in out:
        return True, binary
    return False, (f"{binary} does not answer as litatoli "
                   f"({(err or out).strip()[:120] or f'exit {rc}'})")


def _ed25519_check(binary, binary_ok):
    """The signer key, as litatoli sees it: ``litatoli export-pubkey`` prints
    the key every entry is signed with, or fails when there is none."""
    if binary_ok:
        rc, out, err = _run([binary, "export-pubkey"])
        key = out.strip().split()[0] if out.strip() else ""
        if rc == 0 and _is_hex_key(key):
            return True, key
        return False, ("litatoli export-pubkey found no Ed25519 key: run `litatoli keygen`, "
                       f"or set LITATOLI_ED25519_KEY[_FILE] ({err.strip()[:120]})")
    found = _key(["LITATOLI_ED25519_KEY_FILE"], ["LITATOLI_ED25519_KEY"], "ed25519.key")
    return bool(found), (found or "set LITATOLI_ED25519_KEY_FILE, or "
                         "~/.config/litatoli/ed25519.key")


def _sandbox_check():
    """What `run` asks the default preset's backend (bwrap): measured here by
    running it, as ``TrustLevel1Backend.is_available`` does. Importing nazelo
    said Isolate was READY on hosts where every run then refused."""
    import platform

    if platform.system() != "Linux":
        return False, f"the sandbox needs Linux, this is {platform.system()}"
    try:
        from nazelo.backends import fs_launcher_status
        ok, reason = fs_launcher_status()
    except Exception as exc:  # noqa: BLE001 — report, don't raise
        return False, f"{type(exc).__name__}: {exc}"
    return ok, ("bwrap runs" if ok else reason)


def _egress_check():
    """The question `run` asks before it grants egress, asked the same way."""
    try:
        from nazelo.ebpf_egress import EbpfEgressController
        reason = EbpfEgressController.unavailable_reason()
    except Exception as exc:  # noqa: BLE001 — report, don't raise
        return False, f"{type(exc).__name__}: {exc}"
    if reason is None:
        return True, "the eBPF egress filter can be attached here"
    code, detail = reason
    return False, f"[{code}] {detail}"


def run_checks():
    """Return the list of Checks. Never raises.

    Each check asks what `run` asks, the way `run` asks it — a doctor that
    answers READY for a capability `run` then refuses is worse than none."""
    checks = []

    ok, detail = _import_ok("nazelo")
    checks.append(Check("python: import nazelo", ok, "isolate", detail))
    ok, detail = _sandbox_check()
    checks.append(Check("sandbox backend (bwrap) runs", ok, "isolate", detail))

    lb = _litatoli_binary()
    lb_ok, detail = _litatoli_check(lb)
    checks.append(Check("litatoli binary", lb_ok, "seal", detail))

    sk = _key(["LITATOLI_KEY_FILE"], ["LITATOLI_SIGNING_KEY"], "signing.key")
    checks.append(Check(
        "litatoli signing key (BLAKE3)", bool(sk), "seal",
        sk or "set LITATOLI_SIGNING_KEY or LITATOLI_KEY_FILE, or "
              "~/.config/litatoli/signing.key (litatoli keygen)"))

    ok, detail = _ed25519_check(lb, lb_ok)
    checks.append(Check("litatoli signer key (Ed25519)", ok, "seal", detail))

    ok, detail = _egress_check()
    checks.append(Check("eBPF egress enforcement", ok, "egress", detail))

    for mod in ("pimatika", "yaml"):
        ok, detail = _import_ok(mod)
        checks.append(Check(f"python: import {mod}", ok, "permit", detail))

    pc = os.environ.get("PIMATIKA_CLI") or shutil.which("pimatika-cli")
    checks.append(Check(
        "pimatika-cli (to sign a permit)", bool(pc), "permit",
        pc or "build pimatika-cli, or set PIMATIKA_CLI"))

    return checks


def readiness(checks=None):
    """Map each capability to (ready, [blocker names]), cumulative.

    A capability is ready only when its own checks pass AND every lower
    capability is ready — you cannot seal what you cannot run.
    """
    checks = checks if checks is not None else run_checks()
    ready = {}
    upstream: list[str] = []
    for cap in CAPABILITIES:
        own = [c.name for c in checks if c.capability == cap and not c.ok]
        # A capability blocked only by a LOWER one must still say what stops it.
        # It used to report "blocked" with an empty blocker list, which the CLI
        # rendered as "blocked by: " — a refusal naming nothing, in the first
        # command anyone runs. The cause is the same cause, one rung down, so
        # that is what it names.
        blockers = own or [f"{name} (needed lower down)" for name in upstream]
        ready[cap] = (not own and not upstream, blockers)
        if own and not upstream:
            upstream = own
    return ready
