# Getting started with naZelo Trust

A guided first success. You will install the stack, run one sealed command, then
run a permit-governed command that shows an ALLOW and a DENY, and finally verify the
sealed chain offline.

Each step ends where `nazelo-trust doctor` says the next capability is READY.
Full setup detail is in [INSTALL.md](INSTALL.md).

## 1. Install

```bash
pip install nazelo-trust        # Python 3.12; pulls in nazelo, pimatika, pimatika-nazelo
nazelo-trust doctor             # → Isolate READY
```

For sealing you also need the `litatoli` binary on `PATH` (or point
`$NAZELO_TRUST_LITATOLI_BINARY` at it) and its keys:

```bash
litatoli keygen                 # writes ~/.config/litatoli/{signing.key,ed25519.key}
nazelo-trust doctor             # → Seal READY
```

`doctor` reports the capabilities in order — isolate → seal → egress → three
bricks — and tells you exactly what each remaining one needs. For egress
enforcement and the permit path, follow the eBPF and `pimatika-cli` steps in
[INSTALL.md](INSTALL.md).

## 2. A sealed run

```bash
# Strict native preset: read-only workspace, deny-all network, sealed by default:
nazelo-trust run -- pytest -q
# run_id: 9f2c… · exit=0 · no egress (deny-all) · sealed → …/chain.jsonl
```

The default `native` preset requests a read-only workspace and deny-all
network. naZelo probes whether this platform can enforce that profile, and
Litatoli seals the run into a signed chain. If the platform backend is missing
or cannot enforce a requested control, Trust refuses the run. If the command
passes but the evidence cannot be sealed, naZelo Trust reports `NOT SEALED` and exits 3 — never a green pass.

**Where the chain is.** Out of the command's reach: one chain per workspace in
your state directory, `~/.local/state/nazelo-trust/evidence/<workspace>-<hash>/chain.jsonl`
(`$XDG_STATE_HOME` and `$NAZELO_TRUST_STATE_DIR` move it). The run prints the
path. `--evidence-log` puts it elsewhere, but never in the workspace or under a
path the command may write: the command could delete or rewrite its own record,
so that is refused before anything runs. A run is sealed only if, at its end,
`litatoli verify-chain` verifies the whole chain against your key and the
records written before the command started are still where they were.

To allow specific egress without a permit, `--allow` rules are enforced by naZelo's
own eBPF filter at the IP/port level. This turns on eBPF enforcement and requires
the eBPF tooling; naZelo Trust refuses to run an egress-granting workload it
cannot enforce:

```bash
# api.github.com's addresses, on ports 80 and 443 — nothing else:
nazelo-trust run --allow api.github.com -- ./deploy.sh
```

Each rule widens what the command can reach, so add only what it needs. A
domain opens ports 80 and 443 of the addresses it resolves to; a CIDR
(`10.0.0.0/8`) opens every port of that range; `port:N` opens port N **to every
destination** — `--allow api.github.com --allow port:443` is HTTPS to the whole
internet, not to GitHub. To hold a host to one port, method and purpose, use a
signed permit (next section).

## 3. A permit-governed run — ALLOW and DENY

For programmatic callers, `result.execution_ok` requires a zero exit, complete
output, no backend refusal and no failed/error execution verification. `result.ok`
also requires a valid seal when one was requested. `--no-seal` skips only that
seal requirement: a truncated or errored execution still fails, even if its
process returned zero. The CLI returns a nonzero status for that case.
JSON preserves `truncated`, `reason`, `verification_status` and the backend's
`runtime_config`, including native resource limits and ambient resource access.
These are execution diagnostics; unsealed JSON is not authenticated evidence.

There are two ways to run.

- **Without a permit**, `--allow` rules are enforced by naZelo's eBPF filter at the
  IP/port level — isolation and sealing, no policy engine.
- **With a signed permit**, PimaTika loads and verifies it and **decides** each
  egress semantically (target, purpose, data_class, method, payload), sealing an
  `EGRESS_ALLOWED` / `EGRESS_DENIED` with a reason the packet layer could never
  give (`PURPOSE_MISMATCH`, `TARGET_NOT_IN_USAGE_CONTRACTS`, …). The allowed
  targets are then projected into naZelo's eBPF filter. PimaTika decides, naZelo
  enforces, Litatoli seals — one `run_id`, one chain, one `permit_digest`.

```bash
nazelo-trust run --permit policy.signed.yaml --code ./app --probe https://1.1.1.1 -- ./app
# PimaTika (permit blake3:7c39…) decided:
#   ALLOW  https://example.com
#   DENY TARGET_NOT_IN_USAGE_CONTRACTS  https://1.1.1.1
# run_id: … · exit=0 · PimaTika-decided, naZelo-enforced · sealed → …/chain.jsonl
```

### Is it the program the permit was signed for?

A permit names the digests of the code, its configuration and its dependencies.
`--code` is required with `--permit`: the run compares the code about to run with
the permit before the sandbox starts. `--config` and `--dependencies` add the
other two:

```bash
nazelo-trust run --permit policy.signed.yaml \
  --code ./app --config ./config.json --dependencies ./vendor -- ./app/main
# … · admission: not-required · workload: verified
```

A file or directory that differs from what was signed stops the run before
anything executes, and the refusal is sealed in the chain
(`nazelo.workload.refused`, with the reason `workload_digest_mismatch`). The
build fills the digests with `pimatika-cli digest-path <path>`, which uses the
same format. The verified code digest is also the artifact digest an
`--intoto` attestation binds to, so `--artifact-digest` is no longer needed.

A committed, reproducible version of this run — with the signed permit, the probe,
the runner, and a captured sample chain — is in
[`examples/conclusive/`](https://github.com/kionowo/nazelo-trust/blob/main/examples/conclusive/) and explained in
[CONCLUSIVE-TEST.md](CONCLUSIVE-TEST.md). Run it:

```bash
sudo env PATH="/path/to/litatoli/dir:$PATH" examples/conclusive/run.sh
```

Nothing to configure: the permit it runs is signed with the keys committed in
[`examples/conclusive/keys/`](https://github.com/kionowo/nazelo-trust/blob/main/examples/conclusive/keys/),
and the script uses them. They are published on purpose — the enforcer verifies
a permit's signature before it will load it, so an example signed with a private
key is an example only its author can run. For your own runs, `litatoli keygen`
writes your own pair and `pimatika-cli sign-permit` signs with it.

### Why not just `nazelo run`?

`nazelo run` is the engine, à la carte: it can seal to Litatoli and enforce
egress with its eBPF filter, but by default it seals **nothing** (a null
recorder). naZelo Trust is the opinionated integration: **sealed by default**,
egress **deny-all by default**, and it refuses to report a run as passed when its
evidence could not be sealed. Pass `--no-seal` when you want naZelo isolation and
optional PimaTika decisions without a Litatoli chain. That run is explicitly
unsealed, writes no attestation and receives no cryptographic assurance claim.

## 4. Verify the chain offline

The same `run_id` is stamped onto every PimaTika egress decision, every sandbox
event, and every sealed chain entry (ADR-0005). Hand it to your dashboards, your
CI, or Litatoli directly, and one query returns everything that happened in one
run — the semantic decisions and the sandbox lifecycle, in one signed chain.

```bash
PUB=$(cat examples/conclusive/sample-chain.pubkey)
HEAD=$(cat examples/conclusive/sample-chain.head)
litatoli verify-chain --log-file examples/conclusive/sample-chain.jsonl --expected-pubkey "$PUB" --expected-head "$HEAD"
# → overall_ok: True · pinned-leaf · head pinned (end-truncation would fail)
```

Query the whole run by its `run_id` — a structured, signed, top-level field, not
buried in the payload:

```bash
litatoli query --log-file examples/conclusive/sample-chain.jsonl --run-id RUN-CONCLUSIVE
# the PimaTika ALLOW and DENY, the naZelo lifecycle, and the sealed output — one chain
```

### Attest a run, and verify it as a third party

`--intoto` writes the run's portable statement and `--sign` its DSSE envelope,
beside it as `<statement>.dsse`. The statement binds to the code the permit
verified (or, without a permit, to `--artifact-digest blake3:<hex>`):

```bash
nazelo-trust run --permit policy.signed.yaml --code ./app \
  --intoto out.json --sign -- ./app/main
# attestation → out.json
# signed → out.json.dsse
```

A relying party checks it with no producer runtime, pinning your key and, when
it has it, the chain:

```bash
PUB=$(litatoli export-pubkey)      # handed over out of band
nazelo-trust verify out.json --producer-key "$PUB" \
  --evidence-log <the chain the run printed> --expected-signer "$PUB"
```

With the chain, `verify` checks the statement's run is in it from its first
record (sealed before the command started) to its last — the run's own last
record, so a chain other runs appended to later still verifies. No statement is
written for a run that is not sealed: the path is left empty, not holding a
previous run's proof.

An external anchor (`--rekor-url`, `--tsa-url`, `--ledger-url`, or the
experimental `--scitt-url`) is claimed only once its receipt verifies — against
`--witness-trusted-key` when you give one, else the key the anchor presents
(SCITT needs the pin). A relying party pins its own with
`verify --trusted-witness-key`. A receipt proves the head existed by the time
the anchor signed; none of them proves it is the latest.

### Exit codes of `run`

| Code | Meaning |
|---|---|
| 0 | the command passed, and the run is sealed (or `--no-seal` was asked for) |
| the command's own | the command failed; the run is sealed (or `--no-seal` was asked for) |
| 2 | refused before the command ran (setup, permit, workload, admission, a chain the command could write, a bad or reused `--run-id`), or naZelo stopped the run |
| 3 | sealing was asked for and the run is not sealed — whatever the command returned; no statement written (not under `--no-fail-closed`) |
| 4 | `--submit` was refused |
| 5 | the run is sealed and its external anchor failed (unreachable, refused, or a receipt that does not verify); no statement written |

A command that exits 0 but whose execution was incomplete (truncated output,
a backend refusal, a failed execution check) returns 1. A command that itself
exits 2, 3, 4 or 5 is indistinguishable by the code alone: `--json` carries
`exit_code`, `sealed` and `seal_problem` separately.

### One page for one run

`nazelo-trust report` reads the same chain back as one page, in the order a
reviewer asks: was it the program the permit was signed for, what did PimaTika
decide, what did the filter drop and let through, and does the record hold.

```bash
nazelo-trust report examples/conclusive/sample-chain.jsonl \
  --pubkey examples/conclusive/sample-chain.pubkey \
  --head   examples/conclusive/sample-chain.head -o run.html
```

It runs `litatoli verify-chain` itself, against the key and head you pass.
Without `--pubkey`, the page opens with **NOT CHECKED** above everything else,
and the command exits 1: a chain checked against the key it carries proves only
that it agrees with itself. Exit 0 means every check the page can make passed;
2 means the file could not be read as one run (codes `chain_unreadable`,
`chain_empty`, `run_ambiguous`, `run_not_found`). `--json` prints the same
report as data, each section with a `status`: `verified`, `failed`,
`recorded`, `not_checked` or `absent`.

The program's own output is on the page, labelled as its own account: a program
saying it was blocked is not evidence that it was, and the filter's counts sit
in their own section. The page runs no script and loads nothing, so it opens
offline. The assurance level and an attestation's witness receipt are not
on it; `nazelo-trust verify` checks those.

## 5. Have the run sealed by a third party

Your chain is signed with your key, so it proves what *you* recorded. To have
it sealed by Litatoli — a key you do not hold — hand it to naZelo SaaS, the
hosted service at `https://api.nazelo.dev`. Nothing is run again, and nothing
runs on the service: the chain and the signed statement are sent as written.

This step is opt-in. A run sends nothing unless it is given `--submit`, and
`--submit` needs a token. The service takes runs only from an organisation
holding a naZelo Critical licence; any other is refused with a 403 and the
reason `no_critical_contract`.

Once, declare the public half of your Litatoli signing key, with a tenant
token for Litatoli SaaS:

```bash
curl -X POST https://api.litatoli.dev/api/v1/producer-keys \
  -H "Authorization: Bearer $LITATOLI_SAAS_TOKEN" -H "Content-Type: application/json" \
  -d "{\"pubkey\": \"$(litatoli export-pubkey)\", \"label\": \"ci-runner-1\"}"
```

Then run with `--submit`:

```bash
export NAZELO_SAAS_TOKEN=<a tenant token for naZelo SaaS>
nazelo-trust run --preset ci --intoto stmt.json --sign --artifact-digest blake3:<hex> \
  --submit -- python3 build.py
# sealed by Litatoli → entry 42 (new)
```

naZelo SaaS seals only what it verified: Litatoli checks the chain against
the keys you declared, the statement must be signed by the key that signed
the chain, and every claim is re-derived from its facts. The chain must hold
one whole lifecycle — created, executed, destroyed, on one sandbox, in that
order, the destruction recording the exit code the execution did — whose
backend enforces the level recorded. The seal holds what the chain records —
trust level, backend, exit code, each control with its proof level — not
anything typed by hand, and it says what that rests on: `basis:
"producer_reported"`. Your key signed it; nothing proves it executed, since
whoever holds the key could write such a chain without a sandbox. No identity
independent of you vouches for runs yet. A refusal names its `reason`
(`no_critical_contract`, `signer_not_registered`, `head_mismatch`, `over_claim`,
`assertion_foreign`, …) and exits 4.

The runs an organisation had sealed stay its own: `GET /api/v1/runs/export`
returns every one of them, whether or not it still holds a Critical licence.

A key that leaked is revoked from the moment it leaked:
`POST /api/v1/producer-keys/<pubkey>/revoke {"at": "<ISO-8601>"}`. A key is
never deleted, so the runs it signed before stay verifiable.

## Machine output and the Python API

Bring your own correlation id (for example your CI run) and get machine output:

```bash
nazelo-trust run --run-id "$CI_RUN_ID" --json -- cargo build
```

A run id is 1 to 128 characters — letters, digits and `. _ : @ + -`, starting
with a letter or digit — and names one run: an id the chain already holds is
refused, since a second run under it would read as the same run.

If you are in a Python codebase:

```python
from nazelo_trust import TrustRun

result = TrustRun(preset="ci").run(["pytest", "-q"])
assert result.ok                 # command passed AND evidence sealed
print(result.run_id, result.evidence_log, result.seal_problem)
```

## Next

- [A real service, end to end](https://github.com/kionowo/nazelo-trust/tree/main/examples/inference-service)
  — an ONNX service with a vendored library that phones home: built, signed,
  run, read back, written as cluster policies, and attacked twice.
- [Operating limits](OPERATING-LIMITS.md) — what each control proves and where it
  stops. Read before trusting a result.
- [Disclosure policy](DISCLOSURE-POLICY.md) — what leaves the machine. Read before
  enabling any export.
- [Integration contract](INTEGRATION-CONTRACT.md) — what the three engines
  guarantee together, and what they do not.
