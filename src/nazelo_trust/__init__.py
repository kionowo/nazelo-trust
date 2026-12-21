"""naZelo Trust — run critical software through the trust stack, get proof.

The three engines, built to work together, wired and sealed by default:

    naZelo (execution) · PimaTika (policy) · Litatoli (evidence)

One command, one ``run_id``, one signed evidence chain.

    from nazelo_trust import TrustRun
    result = TrustRun(preset="dev").run("pytest -q")
    print(result.run_id, result.ok, result.evidence_log)
"""
from __future__ import annotations

__all__ = ["TrustError", "TrustResult", "TrustRun", "WitnessError"]
__version__ = "0.1.0"


def __getattr__(name: str):
    # Lazy, so `import nazelo_trust.receipt` does not pull in the sandbox: a
    # service that only READS what a run produced (naZelo SaaS) installs this
    # package without nazelo and imports that one module.
    if name in __all__:
        from . import run

        return getattr(run, name)
    raise AttributeError(f"module 'nazelo_trust' has no attribute {name!r}")
