"""The ``nazelo-trust`` command — the language-agnostic surface of naZelo Trust.

A dev in any language does not import this package; they run the command and
read the ``run_id`` and the evidence path back. Python is an implementation
detail that never surfaces.

    nazelo-trust run -- pytest -q
    nazelo-trust run --allow api.github.com -- ./deploy.sh
    nazelo-trust run --run-id $CI_RUN --json -- cargo build

A relying party verifies the portable attestation with no producer runtime:

    nazelo-trust verify att.json --trusted-witness-key rekor.pem
"""
from __future__ import annotations

import json
import os
import sys
from pathlib import Path

import click

from . import __version__
from .run import TrustRun, TrustError, WitnessError, dsse_path_for, find_dsse


@click.group()
@click.version_option(version=__version__, message="naZelo Trust %(version)s — naZelo · PimaTika · Litatoli")
def main() -> None:
    """naZelo Trust — run critical software through the trust stack, get proof."""


@main.command(
    context_settings={"ignore_unknown_options": True},
)
@click.argument("command", nargs=-1, required=True)
@click.option("--workspace", default=None, type=click.Path(),
              help="Sandbox working directory (default: current directory).")
# Not a click.Choice: an extension registers presets at import time, and a
# Choice is frozen when this module is imported. The registry validates, and
# its refusal names the package a missing preset ships with.
@click.option("--preset", default="native",
              help="How to run: an isolation profile, or a critical domain when "
                   "the extension is installed. `presets` lists what this "
                   "install knows (default: native).")
@click.option("--allow", "allow", multiple=True,
              help="Egress allow-rule enforced by naZelo's eBPF filter: a domain, port:N, "
                   "a CIDR, or preset:<name>. Repeatable. None = deny-all (no network). "
                   "Mutually exclusive with --permit.")
@click.option("--permit", default=None, type=click.Path(exists=True),
              help="Path to a SIGNED permit. Turns on the PimaTika brick: PimaTika decides "
                   "each egress from the permit, seals the decisions, and naZelo enforces the "
                   "allowed targets. The three-brick path.")
@click.option("--code", default=None, type=click.Path(exists=True),
              help="Required with --permit: the code about to run (a file or a "
                   "directory). Its digest is recomputed and compared with the permit's "
                   "workload_identity.code_digest; a difference refuses the run.")
@click.option("--config", "config_path", default=None, type=click.Path(exists=True),
              help="With --code: the configuration, compared with config_digest.")
@click.option("--dependencies", default=None, type=click.Path(exists=True),
              help="With --code: the dependencies, compared with dependency_digest.")
@click.option("--probe", "probes", multiple=True,
              help="With --permit: an extra target URL to submit to PimaTika (purpose=probe, "
                   "data_class=public) — typically outside the permit, to seal a DENY. Repeatable.")
@click.option("--run-id", default=None,
              help="Correlation id to stamp across all three bricks. Generated if omitted.")
@click.option("--evidence-log", default=None, type=click.Path(),
              help="Where the Litatoli chain is written (default: one chain per workspace "
                   "under ~/.local/state/nazelo-trust/evidence, or $NAZELO_TRUST_STATE_DIR). "
                   "A path the workload can write — the workspace included — is refused.")
@click.option("--litatoli-binary", default=None, type=click.Path(),
              help="Path to the litatoli sealing binary (else $NAZELO_TRUST_LITATOLI_BINARY / PATH).")
@click.option("--no-seal", "no_seal", is_flag=True, default=False,
              help=("Run naZelo and optional PimaTika without a Litatoli chain; "
                    "result is explicitly unsealed."))
@click.option("--timeout", default=300, type=int, help="Per-command timeout (seconds).")
@click.option("--no-fail-closed", is_flag=True, default=False,
              help="Do NOT fail the run when evidence cannot be sealed. Use only when losing "
                   "evidence is genuinely preferable to failing.")
@click.option("--json", "as_json", is_flag=True, default=False, help="Emit the result as JSON.")
@click.option("--intoto", "intoto_out", default=None, type=click.Path(),
              help="Write this run's portable in-toto runtime-enforcement attestation to PATH "
                   "(a third party can verify it without our runtime).")
@click.option("--artifact-digest", "artifact_digest", default=None,
              help="blake3:<hex> of the artifact being attested. With --code it is the "
                   "code's verified digest and need not be given; given anyway, it must "
                   "match. Without --code it is REQUIRED with --intoto (fail-closed).")
@click.option("--sign", "sign_intoto", is_flag=True, default=False,
              help="Also DSSE-sign the --intoto attestation (via litatoli), verifiable by cosign.")
@click.option("--attest", "attest", is_flag=True, default=False,
              help="Run the adversarial suite to PROVE the workload-scoped posture "
                   "(with an external witness on a MicroVM backend, this unlocks Attested).")
@click.option("--witness-key", "witness_key", default=None, type=click.Path(),
              help="Self-hosted Ed25519 FileWitness at PATH to co-sign the head — unlocks "
                   "Attested; a managed/SCITT witness plugs in behind the same interface.")
@click.option("--rekor-url", "rekor_url", default=None,
              help="Anchor the head in an INDEPENDENT transparency log (Rekor protocol) at "
                   "this URL — the relying party's own PRIVATE/self-hosted instance, a "
                   "staging, or the public log. Only a hash of the head is logged, never "
                   "attestation content. The default remains the offline FileWitness.")
@click.option("--scitt-url", "scitt_url", default=None,
              help="EXPERIMENTAL: anchor in a SCITT Transparency Service "
                   "(draft-ietf-scitt-architecture-22) at this URL; only a hash is "
                   "registered. Proven against a reference service, not a deployed one. "
                   "Needs --witness-trusted-key (the service's key); a Receipt that does "
                   "not verify fails the run with exit 5.")
@click.option("--tsa-url", "tsa_url", default=None,
              help="Anchor with an RFC 3161 Time-Stamp Authority at this URL. Only the "
                   "message-imprint (a hash) is sent, by protocol.")
@click.option("--ledger-url", "ledger_url", default=None,
              help="Anchor in the customer's own append-only registry (an HTTP service, NOT "
                   "the local FileWitness) at this URL. Only a hash is logged.")
@click.option("--witness-trusted-key", "witness_trusted_key", default=None,
              help="The key the external anchor's receipt is checked against before the "
                   "run claims it (a PEM file or literal; hex for --witness-key). Without "
                   "it: the key the anchor presents (Rekor's publicKey, the registry's "
                   "key, the TSA's embedded certificate). Required for --scitt-url. A "
                   "receipt that does not verify fails the run with exit 5.")
@click.option("--approved-certs", "approved_certs_path", default=None, type=click.Path(exists=True),
              help="JSONL store of approved (artifact,policy,posture,backend) certifications. "
                   "With it, a run whose tuple matches none is REFUSED before it starts.")
@click.option("--posture-profile", "posture_profile", default="",
              help="Name this run's posture profile in the admission tuple (default: the preset).")
@click.option("--l7", "l7", is_flag=True, default=False,
              help="Interpose the L7 stream proxy in-sandbox under a bypass lock: "
                   "the workload's only egress path is the proxy, which enforces "
                   "the permit's per-host L7 contract (method, size and body; for "
                   "TLS see --l7-tls). Needs root (CAP_SYS_ADMIN) and a --permit "
                   "with contracts.")
@click.option("--l7-tls", "l7_tls", default="terminate",
              type=click.Choice(["terminate", "sni"]),
              help="With --l7, how a TLS contract is policed. terminate (default): "
                   "the proxy decrypts with a CA made for this run, which the "
                   "sandbox trusts, and decides each request's method and body. "
                   "sni: the host only, the request sealed as unseen — for a "
                   "client that pins its server's key or ignores the system "
                   "trust store.")
@click.option("--eat", "eat_out", default=None, type=click.Path(dir_okay=False),
              help="Also emit an EAT (RFC 9711) posture token at PATH — a portable, "
                   "RATS-readable projection of the attestation's posture, an "
                   "EAT-as-JWT signed with the same Ed25519 key as the chain. "
                   "Requires --intoto.")
@click.option("--eat-key", "eat_key", default=None, type=click.Path(dir_okay=False),
              help="Ed25519 key (seed hex or raw key file) signing the EAT "
                   "(default: $LITATOLI_ED25519_KEY_FILE, then the litatoli key).")
@click.option("--submit", "submit_run", is_flag=True, default=False,
              help="After the run, hand its chain and signed statement to naZelo SaaS "
                   "to have it sealed (needs --intoto and --sign, and NAZELO_SAAS_TOKEN). "
                   "Only what verifies is sealed; the refusal names why otherwise.")
@click.option("--submit-url", "submit_url", default=None, envvar="NAZELO_SAAS_URL",
              help="naZelo SaaS to submit to (default https://api.nazelo.dev).")
@click.option("--otlp", "otlp_out", default=None, type=click.Path(dir_okay=False),
              help="Also write a NON-AUTHORITATIVE OTLP/JSON trace of the run's key "
                   "events at PATH (for a SIEM/observability stack). Litatoli stays "
                   "the sole evidentiary source. Requires --intoto.")
@click.option("--otlp-url", "otlp_url", default=None,
              help="POST the OTLP trace to this OTLP/HTTP endpoint (best-effort; a "
                   "collector outage never affects the run). Requires --intoto.")
@click.option("--otlp-disclosure", "otlp_disclosure", default="minimal",
              type=click.Choice(["minimal", "standard", "verbose"]),
              help="How much detail the OTLP export carries — YOUR choice, safe by "
                   "default: minimal (ids/digests/host-only), standard (+full URLs, "
                   "reasons, exit), verbose (+the workload's sealed self-report).")
def run(command, workspace, preset, allow, permit, code, config_path, dependencies,
        probes, run_id, evidence_log,
        litatoli_binary, no_seal, timeout, no_fail_closed, as_json,
        intoto_out, artifact_digest, sign_intoto, attest, witness_key, rekor_url,
        scitt_url, tsa_url, ledger_url, witness_trusted_key,
        approved_certs_path, posture_profile, l7, l7_tls, eat_out, eat_key,
        submit_run, submit_url,
        otlp_out, otlp_url, otlp_disclosure) -> None:
    """Run COMMAND through the three bricks: naZelo · PimaTika · Litatoli."""
    if sign_intoto and not intoto_out:
        raise click.UsageError("--sign has nothing to sign without --intoto PATH.")
    if submit_run and not (intoto_out and sign_intoto):
        raise click.UsageError(
            "--submit hands over the signed statement: pass --intoto PATH --sign.")
    if submit_run and not os.environ.get("NAZELO_SAAS_TOKEN"):
        raise click.UsageError("--submit needs NAZELO_SAAS_TOKEN, a tenant token for naZelo SaaS.")
    if eat_out and not intoto_out:
        raise click.UsageError("--eat projects the statement, so it needs --intoto PATH.")
    if (otlp_out or otlp_url) and not intoto_out:
        raise click.UsageError("--otlp projects the statement, so it needs --intoto PATH.")
    if no_seal and (evidence_log or litatoli_binary or intoto_out or sign_intoto
                    or attest or witness_key or rekor_url or scitt_url or tsa_url
                    or ledger_url or eat_out
                    or otlp_out or otlp_url or submit_run):
        raise click.UsageError(
            "--no-seal cannot be combined with Litatoli log, attestation, witness, "
            "EAT, OTLP or submission options.")
    # At most one external anchor — they are alternatives, not layers.
    anchors = [("--rekor-url", rekor_url), ("--scitt-url", scitt_url),
               ("--tsa-url", tsa_url), ("--ledger-url", ledger_url)]
    chosen = [name for name, val in anchors if val]
    if len(chosen) > 1:
        raise click.UsageError(
            f"choose ONE external anchor, got {', '.join(chosen)}.")
    witness = None
    # An independent anchor makes "external" mean "not us"; each logs only a hash.
    if rekor_url:
        from .witness import RekorWitness
        witness = RekorWitness(base_url=rekor_url)
    elif scitt_url:
        from .witness_scitt import ScittWitness
        witness = ScittWitness(base_url=scitt_url)
    elif tsa_url:
        from .witness_tsa import TsaWitness
        witness = TsaWitness(base_url=tsa_url)
    elif ledger_url:
        from .witness_ledger import HttpLedgerWitness
        witness = HttpLedgerWitness(base_url=ledger_url)
    elif witness_key:
        from .witness import FileWitness
        witness = FileWitness(Path(witness_key))
    # None: no gate asked for. A store — even an empty one — is a gate.
    approved_certs = None
    if approved_certs_path:
        from .admission import load_approved_certs
        approved_certs = load_approved_certs(Path(approved_certs_path))
    probe_intents = tuple(
        {"target": p, "method": "GET", "payload_kb": 1,
         "purpose": "probe", "data_class": "public"}
        for p in probes
    )
    runner = TrustRun(
        workspace=Path(workspace) if workspace else Path.cwd(),
        preset=preset,
        allow=tuple(allow),
        permit=Path(permit) if permit else None,
        code=Path(code) if code else None,
        config=Path(config_path) if config_path else None,
        dependencies=Path(dependencies) if dependencies else None,
        probes=probe_intents,
        evidence_log=Path(evidence_log) if evidence_log else None,
        litatoli_binary=litatoli_binary,
        fail_closed=not no_fail_closed,
        seal_litatoli=not no_seal,
        timeout=timeout,
        intoto_out=Path(intoto_out) if intoto_out else None,
        artifact_digest=artifact_digest,
        sign_intoto=sign_intoto,
        attest=attest,
        witness=witness,
        witness_trusted_key=(Path(witness_trusted_key).read_text().strip()
                             if witness_trusted_key and os.path.isfile(witness_trusted_key)
                             else witness_trusted_key),
        approved_certs=approved_certs,
        posture_profile=posture_profile,
        l7=l7,
        l7_tls=l7_tls,
        eat_out=Path(eat_out) if eat_out else None,
        eat_key=eat_key,
        otlp_out=Path(otlp_out) if otlp_out else None,
        otlp_url=otlp_url,
        otlp_disclosure=otlp_disclosure,
    )
    try:
        result = runner.run(list(command), run_id=run_id)
    except WitnessError as exc:
        # The run ran and is sealed; its anchor failed. A code of its own, so a
        # pipeline can tell this from a refusal before the run (2), a run that
        # is not sealed (3) and the workload's own failure.
        if as_json:
            click.echo(json.dumps({**exc.result.as_dict(), "witness_error": str(exc)},
                                  indent=2))
        click.echo(click.style(f"Error: {exc}", fg="red"), err=True)
        raise SystemExit(5)
    except TrustError as exc:
        click.echo(click.style(f"Error: {exc}", fg="red"), err=True)
        raise SystemExit(2)

    if as_json:
        click.echo(json.dumps(result.as_dict(), indent=2))
    else:
        if result.stdout:
            click.echo(result.stdout, nl=False)
        if result.stderr:
            click.echo(result.stderr, nl=False, err=True)
        if result.policy_engine == "pimatika":
            click.echo(click.style(
                f"PimaTika (permit {result.permit_digest[:20]}…) decided:", fg="magenta"), err=True)
            for d in result.decisions:
                verb = click.style("ALLOW", fg="green") if d["allowed"] else click.style(
                    f"DENY {d['reason']}", fg="red")
                click.echo(f"  {verb}  {d['target']}", err=True)
        if result.sealed:
            seal = click.style("sealed", fg="green")
        elif not runner.seal_litatoli:
            seal = "unsealed (requested)"
        else:
            seal = click.style("NOT SEALED", fg="red")
        if result.policy_engine == "pimatika":
            gov = "PimaTika-decided, naZelo-enforced"
        elif result.egress_governed:
            gov = "egress enforced (eBPF, no policy engine)"
        else:
            gov = "no egress (deny-all)"
        click.echo(
            click.style(f"run_id: {result.run_id}", fg="cyan")
            + f" · exit={result.exit_code} · {gov} · {seal}"
            + (f" → {result.evidence_log}" if result.evidence_log else "")
            + f"\n  assurance: {result.assurance_ceiling or 'none'} · witness: {result.witness_status}"
            + f" · admission: {result.admission_status}"
            + f" · workload: {result.workload_status}",
            err=True,
        )
        if result.seal_problem and runner.seal_litatoli:
            click.echo(click.style(f"  not sealed: {result.seal_problem}", fg="red"),
                       err=True)
        # Without fail-closed the run goes on past an entry it lost; say which,
        # since that alone keeps it below attested.
        if result.evidence_lost:
            click.echo(click.style(
                f"  evidence lost: {len(result.evidence_lost)} record(s) did not reach the "
                f"chain ({', '.join(sorted(set(result.evidence_lost)))}); not attested",
                fg="red"), err=True)
        # A probe whose record the chain did not take is the producer's word
        # alone: the suite fails on it, and the reader is told which.
        for probe in (result.adversarial or {}).get("probes", ()):
            if probe.get("sealed") is False:
                click.echo(click.style(
                    f"  adversarial: probe {probe['probe']} — its record could not be "
                    "sealed; the suite does not pass", fg="red"), err=True)
    if intoto_out and result.attestation:
        click.echo(click.style(f"attestation → {intoto_out}", fg="cyan"), err=True)
        if sign_intoto:
            click.echo(click.style(
                f"signed → {dsse_path_for(intoto_out)}", fg="cyan"), err=True)
    elif intoto_out:
        click.echo(click.style(
            f"no attestation written to {intoto_out}: the run is not sealed, and a "
            "statement about a run with no evidence behind it would prove nothing",
            fg="red"), err=True)
    if submit_run and result.attestation:
        _submit(result, intoto_out, submit_url)
    elif submit_run:
        click.echo(click.style("not submitted: there is no attestation to hand over",
                               fg="red"), err=True)
    # An unsealed run is a failure even if the command passed, and that answer
    # comes first: the workload's own exit code, returned instead, said nothing
    # of a run whose evidence did not make it into the chain.
    if not result.sealed and runner.seal_litatoli and runner.fail_closed:
        raise SystemExit(3)
    # An incomplete execution is a failure even without a requested seal.
    # Preserve the workload's nonzero exit; zero cannot hide a backend error.
    if not result.execution_ok:
        if not as_json and result.exit_code == 0:
            click.echo(click.style(
                f"execution incomplete: reason={result.reason or '-'} "
                f"truncated={result.truncated} status={result.verification_status or '-'}",
                fg="red"), err=True)
        raise SystemExit(result.exit_code or 1)


@main.command(name="presets")
@click.option("--json", "as_json", is_flag=True, default=False, help="Emit the list as JSON.")
def presets_cmd(as_json) -> None:
    """List the presets this install knows, and where each comes from."""
    from . import presets as _presets

    rows = [
        {"name": p.name,
         "summary": p.summary,
         "provided_by": p.provided_by or "nazelo-trust"}
        for p in _presets.all_presets()
    ]
    if as_json:
        click.echo(json.dumps(rows, indent=2))
        return
    width = max((len(r["name"]) for r in rows), default=0)
    for r in rows:
        click.echo(f"  {r['name']:<{width}}  {r['summary']}  [{r['provided_by']}]")
    if not any(r["provided_by"] == _presets.CRITICAL_EXTENSION for r in rows):
        click.echo()
        if _presets._extension_is_installed():
            click.echo(
                f"{_presets.CRITICAL_EXTENSION} is installed. Its domain "
                f"presets are listed by nazelo-trust-critical presets."
            )
        else:
            click.echo(
                f"Presets that boot a simulated peer for a critical domain ship "
                f"with {_presets.CRITICAL_EXTENSION}."
            )


@main.command()
@click.option("--json", "as_json", is_flag=True, default=False, help="Emit the report as JSON.")
def doctor(as_json) -> None:
    """Check the integration stack: what's ready, and what's missing."""
    from . import _baseline
    from .doctor import CAPABILITIES, readiness, run_checks

    checks = run_checks()
    ready = readiness(checks)

    if as_json:
        click.echo(json.dumps({
            "versions": _baseline.versions(),
            "checks": [{"name": c.name, "ok": c.ok, "capability": c.capability,
                        "detail": c.detail} for c in checks],
            "ready": {cap: ok for cap, (ok, _b) in ready.items()},
        }, indent=2))
        raise SystemExit(0 if ready["permit"][0] else 1)

    _cap_label = {
        "isolate": "Isolate (run in a naZelo sandbox)",
        "seal": "Seal (sign the run into a Litatoli chain)",
        "egress": "Egress (enforce + observe network with eBPF)",
        "permit": "Three bricks (PimaTika decides from a signed permit)",
    }
    for cap in CAPABILITIES:
        click.echo(click.style(f"\n{_cap_label[cap]}", bold=True), err=True)
        for c in (c for c in checks if c.capability == cap):
            mark = click.style("✓", fg="green") if c.ok else click.style("✗", fg="red")
            click.echo(f"  {mark} {c.name}" + ("" if c.ok else f"  — {c.detail}"), err=True)

    click.echo("", err=True)
    for cap in CAPABILITIES:
        ok, blockers = ready[cap]
        verb = click.style("READY", fg="green") if ok else click.style("blocked", fg="red")
        tail = "" if ok else " by: " + ", ".join(blockers)
        click.echo(f"{_cap_label[cap].split(' (')[0]:22} {verb}{tail}", err=True)

    # What it is speaking to, read now — not a sentence frozen into the source
    # on the day someone last checked. A missing engine is named as missing.
    versions = ", ".join(
        f"{name} {v}" if v else f"{name} (not installed)"
        for name, v in _baseline.versions().items()
    )
    click.echo(click.style(f"\n{versions}", fg="cyan"), err=True)
    raise SystemExit(0 if ready["permit"][0] else 1)


@main.command()
@click.argument("statement", type=click.Path(exists=True, dir_okay=False))
@click.option("--trusted-witness-key", "trusted_key", default=None,
              help="The witness/log key the RELYING PARTY pins to PROVE an "
                   "'attested' claim: a PEM (Rekor / SCITT / TSA cert / customer "
                   "ledger) or a hex ed25519 key (FileWitness) — a file path or the "
                   "literal key. Required to accept 'attested'; the receipt is "
                   "re-verified against THIS key, never one read from the statement.")
@click.option("--evidence-log", "evidence_log", default=None,
              type=click.Path(exists=True, dir_okay=False),
              help="Also verify the sealed Litatoli chain AND cross-check its head "
                   "against the attestation — proving the statement reflects a "
                   "real, valid run (needs --expected-signer).")
@click.option("--expected-signer", "expected_signer", default=None,
              help="Ed25519 hex pinning the chain's signer (required with "
                   "--evidence-log; an unpinned chain proves no identity).")
@click.option("--dsse", "dsse_path", default=None, type=click.Path(dir_okay=False),
              help="Verify the DSSE signature envelope over the statement "
                   "(default: <statement>.dsse if present). Needs --producer-key.")
@click.option("--producer-key", "producer_key", default=None,
              help="Ed25519 hex pinning the DSSE signer, to verify authenticity of "
                   "the statement bytes. Also pins the EAT signer for --eat.")
@click.option("--eat", "eat_path", default=None, type=click.Path(dir_okay=False),
              help="Verify an EAT (RFC 9711) posture token: its EdDSA signature "
                   "against --producer-key, and that its claims match this "
                   "statement (run_id, artifact, assurance, chain head).")
@click.option("--litatoli-binary", "litatoli_binary", default=None,
              type=click.Path(), help="Path to the litatoli binary (for --evidence-log).")
@click.option("--require-binding", is_flag=True, default=False,
              help="Demand a certification->deployment binding (present only when "
                   "the run was admission-gated). Off by default.")
@click.option("--json", "as_json", is_flag=True, default=False,
              help="Emit the verdict as JSON.")
def verify(statement, trusted_key, evidence_log, expected_signer, dsse_path,
           producer_key, eat_path, litatoli_binary, require_binding, as_json) -> None:
    """Third-party check of a runtime-enforcement attestation — no producer runtime.

    Runs up to three checks, each fail-closed, at the depth your evidence allows:

    \b
      contract — re-derive every assertion's class, refuse any over-claim, and
                 PROVE an 'attested' ceiling by re-verifying the embedded receipt
                 against the key YOU pin (never one read from the statement);
      chain    — (with --evidence-log) verify the sealed Litatoli chain and
                 cross-check its head against the attestation, so a statement
                 cannot claim a chain head that has no valid chain behind it;
      dsse     — (with --producer-key) verify the DSSE signature over the exact
                 statement bytes.

    Exits non-zero if ANY requested check fails — the load-bearing CI property."""
    from .intoto import verify_runtime_enforcement

    key = trusted_key
    if key and os.path.exists(key):
        key = Path(key).read_text().strip()
    try:
        stmt = json.loads(Path(statement).read_text())
    except (OSError, json.JSONDecodeError) as e:
        raise click.UsageError(f"cannot read a JSON statement from {statement}: {e}")

    checks: dict = {}
    problems: list = []

    # 1. Contract + witness.
    res = verify_runtime_enforcement(
        stmt, require_binding=require_binding, trusted_witness_key=key)
    checks["contract"] = res.ok
    problems += res.problems

    # 2. Sealed chain + head cross-check (optional depth).
    if evidence_log:
        ok, detail = _verify_chain_and_head(
            litatoli_binary, evidence_log, expected_signer, stmt)
        checks["chain"] = ok
        if not ok:
            problems.append(detail)

    # 3. DSSE signature. Asked for by --dsse or by pinning a --producer-key;
    #    once asked, it needs both an envelope (default <statement>.dsse) and
    #    the pinned key, and a missing one is a failure, never a skipped check.
    # The envelope `run --sign` writes (out.json.dsse), or the out.dsse it
    # wrote before the two agreed on a name.
    auto_dsse = dsse_path or str(find_dsse(statement) or dsse_path_for(statement))
    if dsse_path or producer_key:
        if not producer_key:
            checks["dsse"] = False
            problems.append("--dsse given but no --producer-key pinned to verify it")
        elif not os.path.exists(auto_dsse):
            checks["dsse"] = False
            problems.append(
                f"no DSSE envelope at {auto_dsse}: a pinned --producer-key has "
                "nothing to verify")
        else:
            ok, detail = _verify_dsse(auto_dsse, stmt, producer_key)
            checks["dsse"] = ok
            if not ok:
                problems.append(detail)

    # 4. EAT posture token — verify the signature against the pinned key AND that
    #    its claims match this statement (no independent, drifting posture).
    if eat_path:
        if not producer_key:
            checks["eat"] = False
            problems.append("--eat given but no --producer-key pinned to verify it")
        else:
            from .eat import decode_eat_jwt, verify_eat_against_statement
            try:
                claims = decode_eat_jwt(Path(eat_path).read_text().strip(), producer_key)
                ok, eat_probs = verify_eat_against_statement(claims, stmt)
                checks["eat"] = ok
                problems += eat_probs
            except (OSError, ValueError) as e:
                checks["eat"] = False
                problems.append(f"EAT verification failed: {e}")

    overall = not problems
    if as_json:
        click.echo(json.dumps({"ok": overall, "ceiling": res.ceiling,
                               "checks": checks, "problems": problems}, indent=2))
    else:
        mark = click.style("OK", fg="green", bold=True) if overall \
            else click.style("REFUSED", fg="red", bold=True)
        click.echo(f"{mark}  assurance: {res.ceiling or 'none'}", err=True)
        for name, ok in checks.items():
            m = click.style("✓", fg="green") if ok else click.style("✗", fg="red")
            click.echo(f"  {m} {name}", err=True)
        for p in problems:
            click.echo("    " + click.style("·", fg="red") + f" {p}", err=True)
    raise SystemExit(0 if overall else 1)


@main.command()
@click.argument("chain", type=click.Path(exists=True, dir_okay=False))
@click.option("--pubkey", default=None,
              help="The Ed25519 key (hex, or a file holding it) the chain must be "
                   "signed by. Without it, integrity is NOT CHECKED.")
@click.option("--head", default=None,
              help="The head recorded when the chain was sealed (hex, or a file). "
                   "Without it, entries cut from the end would not show.")
@click.option("--run-id", default=None, help="The run to show, when the chain holds several.")
@click.option("-o", "--output", default=None, type=click.Path(dir_okay=False),
              help="Write the HTML page here (default: standard output).")
@click.option("--json", "as_json", is_flag=True, default=False,
              help="Print the report as JSON instead of HTML.")
@click.option("--litatoli-binary", "litatoli_binary", default=None, type=click.Path(),
              help="Path to the litatoli binary that verifies the chain.")
def report(chain, pubkey, head, run_id, output, as_json, litatoli_binary) -> None:
    """One page for one run: the program, the decisions, the filter, the seal.

    Reads the sealed chain, has `litatoli verify-chain` check it against the key
    and head you pin, and answers in order: was it the program the permit was
    signed for, what did PimaTika decide, what did the filter drop and let
    through, and does the record hold. The page loads nothing and runs no
    script, so it opens offline.

    \b
    Exit 0 when every check the page can make passed, 1 otherwise, 2 when the
    chain cannot be read as one run."""
    from .report import ReportError, build_report, render_html, verify_chain
    from .run import _resolve_litatoli_binary

    def literal_or_file(value):
        if value and os.path.isfile(value):
            return Path(value).read_text().strip()
        return value

    integrity = verify_chain(_resolve_litatoli_binary(litatoli_binary), Path(chain),
                             literal_or_file(pubkey), literal_or_file(head))
    try:
        rep = build_report(Path(chain), integrity=integrity, run_id=run_id)
    except ReportError as exc:
        click.echo(f"refused [{exc.reason}]: {exc}", err=True)
        raise SystemExit(2)
    text = json.dumps(rep, indent=2) + "\n" if as_json else render_html(rep)
    if output:
        Path(output).write_text(text, encoding="utf-8")
        click.echo(f"wrote {output}", err=True)
    else:
        click.echo(text, nl=False)
    raise SystemExit(0 if rep["ok"] else 1)


def _verify_chain_and_head(binary, evidence_log, expected_signer, stmt):
    """Verify the sealed chain with a pinned signer, then find THIS run in it.

    The statement's ``chain_span`` names the run's first record (sealed before
    its command started) and its last, whose signature is ``chain_head``. Both
    must be in the chain at those seqs, with those signatures, and litatoli
    must have verified them: together with its continuity check that is the
    whole run, pre-exec records included.

    Compared with the run's OWN last record, not the file's: a chain is shared
    by every run of a workspace, and a run sealed before another one is still
    a run of that chain. Fail-closed on every branch."""
    from .run import (TrustError, _read_entries, _resolve_litatoli_binary,
                      _verified_seqs, entry_at, verify_chain_report)

    if not expected_signer:
        return False, ("--evidence-log needs --expected-signer: an unpinned chain "
                       "is self-consistent even when re-signed by an attacker")
    bin_path = _resolve_litatoli_binary(binary)
    if not bin_path:
        return False, "litatoli binary not found to verify the chain (--litatoli-binary)"
    try:
        report = verify_chain_report(bin_path, Path(evidence_log), expected_signer)
    except TrustError as e:
        return False, f"chain verification could not run: {e}"
    if not report.get("overall_ok"):
        return False, "the sealed chain failed verification"
    pred = stmt.get("predicate") or {}
    claimed = pred.get("chain_head")
    span = pred.get("chain_span")
    if not claimed:
        return False, "the attestation names no chain head: it is not a sealed run's"
    if not (isinstance(span, dict) and isinstance(span.get("first_seq"), int)
            and isinstance(span.get("last_seq"), int)
            and isinstance(span.get("first_entry"), str)):
        return False, ("the attestation carries no chain_span, so nothing says where "
                       "the run begins in this chain; its records before the command "
                       "ran cannot be checked (produced by an older nazelo-trust?)")
    verified = _verified_seqs(report)
    entries = _read_entries(Path(evidence_log))
    first, last = entry_at(entries, span["first_seq"]), entry_at(entries, span["last_seq"])
    if (first is None or span["first_seq"] not in verified
            or first.get("blake3_signature") != span["first_entry"]):
        return False, (f"the chain does not hold the run's first record at seq "
                       f"{span['first_seq']}: what was sealed before the command ran "
                       "is not in this chain")
    if (last is None or span["last_seq"] not in verified
            or last.get("blake3_signature") != claimed):
        return False, (f"attestation chain_head does not match the run's last record "
                       f"at seq {span['last_seq']} ({claimed!r} vs "
                       f"{(last or {}).get('blake3_signature')!r})")
    run_id = pred.get("run_id")
    for e in (first, last):
        if (e.get("payload") or {}).get("run_id") != run_id:
            return False, (f"the record at seq {e.get('seq')} is another run's, not "
                           f"{run_id!r}")
    return True, "ok"


def _submit(result, intoto_out, submit_url) -> None:
    """Hand the finished run to naZelo SaaS; exit 4 on a refusal."""
    from .receipt import ReceiptRefused
    from .submit import DEFAULT_URL, SubmitRefused, submission, submit

    try:
        body = submission(dsse_path_for(intoto_out), Path(result.evidence_log))
        sealed = submit(body, url=submit_url or DEFAULT_URL,
                        token=os.environ["NAZELO_SAAS_TOKEN"])
    except ReceiptRefused as exc:
        click.echo(click.style(f"not submitted [{exc.reason}]: {exc.message}", fg="red"), err=True)
        raise SystemExit(4)
    except SubmitRefused as exc:
        hint = ("  Declare this run's signing key at Litatoli first: "
                "POST /api/v1/producer-keys with the key `litatoli export-pubkey` prints."
                if exc.reason == "signer_not_registered" else "")
        click.echo(click.style(
            f"naZelo SaaS refused the run [{exc.reason or exc.status}]: {exc.message}{hint}",
            fg="red"), err=True)
        raise SystemExit(4)
    click.echo(click.style(
        f"sealed by Litatoli → entry {sealed.get('seal_seq')} "
        f"({'already sealed' if sealed.get('already_sealed') else 'new'})", fg="cyan"), err=True)


def _verify_dsse(dsse_path, statement_obj, producer_key_hex):
    """Verify a DSSE Ed25519 envelope: its payload IS this statement, and the
    signature verifies against the PINNED producer key. Fail-closed. The check
    is ``receipt``'s, the one naZelo SaaS runs too."""
    from .receipt import ReceiptRefused, statement_of, verify_envelope

    try:
        env = json.loads(Path(dsse_path).read_text())
        if statement_of(env) != statement_obj:
            return False, "the DSSE payload does not match the statement"
    except (OSError, ValueError, ReceiptRefused) as e:
        return False, f"the DSSE envelope cannot be read ({type(e).__name__})"
    if not verify_envelope(env, producer_key_hex):
        return False, "DSSE signature does not verify against the pinned key"
    return True, "ok"


def product_entry(product, version=None):
    """The console-script, and the name it reports for `--version`.

    A factory, so a distribution built on this one can pass its own name and
    *version* and have `--version` report the package the user actually
    installed.

    **One command, and it seals unless told not to.** Sealing was an opt-in
    flag once, which meant a run could finish with nothing written and look
    exactly like one that was recorded. Not sealing is now the explicit
    choice, `--no-seal`.
    """
    def _main():
        if "--version" in sys.argv:
            click.echo(
                f"{product} {version or __version__} — naZelo · PimaTika · Litatoli")
            sys.exit(0)
        main()
    return _main


trust_main = product_entry("naZelo Trust")


if __name__ == "__main__":  # pragma: no cover
    trust_main()


# Signing in without leaving the terminal.
#
# The whole flow is `lisaba_saas_client` — the RFC 8252 loopback sign-in and
# the session file at ~/.config/nazelo-trust/session.json in 0600. Six products
# need the same functions; the first one to need them wrote them in its own
# tree, and copying that is how a repair lands on one side and nowhere else.
#
# It is the distribution `lisaba-saas-client`, built from the lisaba
# repository, and it is not declared here, not even as an extra: it is on no
# package index, and this package is published to PyPI, where an extra naming
# it would install whatever someone registered under that name.
try:  # pragma: no cover — the client is optional for an offline install
    from lisaba_saas_client import build_account_commands as _build_account

    main.add_command(
        _build_account(
            product="nazelo-trust",
            default_gateway="https://api.nazelo.dev",
            env_var="NAZELO_SAAS_URL",
            # Nothing to buy: the composition is free, and the hosted
            # service comes with a naZelo Critical contract.
            sells=False,
        )
    )
except (ImportError, TypeError):
    # This command line runs offline in estates that never reach a gateway.
    # A missing client removes `account` and nothing else — and so does an
    # older one that does not know `sells` yet.
    pass
