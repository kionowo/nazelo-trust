"""Tests for `nazelo-trust doctor`."""
from __future__ import annotations

from nazelo_trust.doctor import CAPABILITIES, Check, readiness, run_checks


def _checks(**oks):
    """Build one Check per capability with the given ok flags."""
    return [Check(name=cap, ok=oks[cap], capability=cap, detail="") for cap in CAPABILITIES]


def test_run_checks_returns_checks_and_never_raises():
    checks = run_checks()
    assert checks and all(c.capability in CAPABILITIES for c in checks)


def test_readiness_all_ok():
    r = readiness(_checks(isolate=True, seal=True, egress=True, permit=True))
    assert all(ok for ok, _ in r.values())


def test_readiness_is_cumulative():
    # seal fails → seal and everything above it are blocked, isolate still ok.
    r = readiness(_checks(isolate=True, seal=False, egress=True, permit=True))
    assert r["isolate"][0] is True
    assert r["seal"][0] is False
    assert r["egress"][0] is False   # cannot enforce a run you cannot seal
    assert r["permit"][0] is False


def test_readiness_reports_blockers_by_name():
    checks = [
        Check("import nazelo", True, "isolate", ""),
        Check("litatoli binary", False, "seal", "missing"),
    ]
    r = readiness(checks)
    assert r["seal"] == (False, ["litatoli binary"])


def test_readiness_own_check_blocks_even_if_lower_ok():
    r = readiness(_checks(isolate=True, seal=True, egress=False, permit=True))
    assert r["egress"][0] is False
    assert r["permit"][0] is False       # permit sits above a blocked egress


def test_a_capability_blocked_from_below_still_names_its_cause():
    """A refusal has to say WHICH refusal it is, including this one.

    Readiness is cumulative, so a broken engine low down blocks everything
    above it. Those upper capabilities had no blocker of their own, so the map
    reported them blocked with an empty list and the CLI rendered
    "blocked by: " — a refusal naming nothing, in the first command anyone
    runs.
    """
    checks = [
        Check("import nazelo", True, "isolate", ""),
        Check("litatoli binary", False, "seal", "missing"),
        Check("pimatika-cli", True, "egress", ""),
        Check("import pimatika", True, "permit", ""),
    ]
    r = readiness(checks)
    assert r["seal"] == (False, ["litatoli binary"])
    for cap in ("egress", "permit"):
        ok, blockers = r[cap]
        assert ok is False
        assert blockers, f"{cap} is blocked and names nothing"
        assert "litatoli binary" in blockers[0], blockers


def test_the_first_failure_is_the_one_reported_downstream():
    """Not every failure below, just the one that actually stopped the chain —
    a reader chasing four names for one cause fixes the wrong thing first."""
    checks = [
        Check("import nazelo", False, "isolate", "missing"),
        Check("litatoli binary", False, "seal", "missing"),
        Check("pimatika-cli", True, "egress", ""),
        Check("import pimatika", True, "permit", ""),
    ]
    r = readiness(checks)
    assert r["isolate"] == (False, ["import nazelo"])
    assert r["seal"][1] == ["litatoli binary"]      # its own, which it has
    assert r["egress"][1] == ["import nazelo (needed lower down)"]
