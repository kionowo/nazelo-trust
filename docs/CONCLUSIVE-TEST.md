# The conclusive test — all three bricks, for real

End-to-end proof that naZelo Trust does what it claims: **PimaTika decides** each
egress from a signed permit, **naZelo enforces** the decision on the wire, **Litatoli
seals** it all into one signed chain, joined by one `run_id`. Run as root with
eBPF on 2026-08-11.

Everything here is **committed and reproducible** — the permit, the probe, the
runner, and a captured sample chain live in [`examples/conclusive/`](https://github.com/kionowo/nazelo-trust/blob/main/examples/conclusive/).

**Sibling conclusive runs (also root, also non-KVM).** The same
`examples/conclusive/` directory now carries three more, each proving a V2
enforcement end-to-end at the kernel:

- [`run_sg.sh`](https://github.com/kionowo/nazelo-trust/blob/main/examples/conclusive/run_sg.sh) — **service-graph narrowing**: a
  contract-permitted target that is not an out-edge of this service is dropped by
  the eBPF filter, not merely un-projected.
- [`run_l7.sh`](https://github.com/kionowo/nazelo-trust/blob/main/examples/conclusive/run_l7.sh) + `l7_in_sandbox.py` — **L7
  in-sandbox**: the workload reaches an allowed host ONLY through the stream proxy
  (bypass lock), a direct connection is dropped, a forbidden host is dropped by
  the proxy.
- The **process-governance** and **secrets-broker** runs are non-privileged
  (bwrap only).

## Deterministic variant for CI

The run above uses `example.com` and its public IP — fine as an internet smoke
test, but not reproducible. [`examples/ci/run-deterministic.sh`](https://github.com/kionowo/nazelo-trust/blob/main/examples/ci/run-deterministic.sh)
(driven by the `test_deterministic_local_e2e` test) removes both the internet and
DNS dependencies:

- **ALLOW** = a local HTTP server on a free port, reachable from the sandbox's
  netns via the veth gateway. The permit is signed *at test time* against the local
  address (discovered without DNS, via the interface that holds the default
  route), so it is reproducible on any host **that has a default route** — not a
  literally-any-host claim.
- **DENY** = `192.0.2.123` (TEST-NET-1, RFC 5737 — reserved for docs), dropped by
  the eBPF filter before it leaves the host, so the deny is deterministic without
  it being reachable. It is deliberately **non-symmetric** (reversed: 123.2.0.192)
  so the enforcer's sealed drop evidence doubles as an end-to-end endianness
  guard — the test asserts `sandbox.network.blocked` names `192.0.2.123` exactly.

Same three-brick guarantee, same pinned + head-verified chain, no network flake.
It needs the same privileged runner (root + eBPF + keys) plus `pimatika-cli` to
sign; the test skips cleanly when those are absent (and `NAZELO_TRUST_REQUIRE_E2E=1` turns
that skip into a failure, for a dedicated privileged CI job).

> **Head-receipt caveat.** The receipt records the trusted head separately from
> the chain, which catches truncation. It is not itself signed: an attacker who
> can rewrite BOTH the chain and the receipt could make them agree. For a hostile
> setting, publish the head to an independent location (CI logs, a witness, a
> second host) — `litatoli witness-sign` produces a signed `WitnessedHead` for
> exactly this.

## What it needs

- Linux, **root** (a per-run network namespace needs `CAP_SYS_ADMIN`).
- eBPF tooling on PATH: `bpftool`, `tc`, `clang`, `nsenter`.
- The `litatoli` binary on PATH, and its keys: `LITATOLI_KEY_FILE` (BLAKE3 chain)
  and `LITATOLI_ED25519_KEY_FILE` (Ed25519 signer). The permit is signed with the
  same keys (`pimatika-cli sign-permit`).
- A workspace under a real filesystem (bwrap cannot bind a `tmpfs` path).

## The policy — a signed permit

[`examples/conclusive/permit.signed.yaml`](https://github.com/kionowo/nazelo-trust/blob/main/examples/conclusive/permit.signed.yaml)
declares ONE usage contract and `default_policy: DENY`:

```yaml
intent_profile:
  usage_contracts:
  - name: probe-example
    target: https://example.com
    purpose: conclusive-network-probe
    data_class: public
    allowed_methods: [CONNECT, GET]
    max_payload_kb: 64
```

It is also about one program: its `workload_identity.code_digest` is the digest
of `probe.py` (`pimatika-cli digest-path probe.py`). `run.sh` passes
`--code probe.py`, and the run refuses to start if the probe was changed since
the permit was signed.

## Run it

```bash
sudo env PATH="/path/to/litatoli/dir:$PATH" examples/conclusive/run.sh
```

Nothing to configure: the permit it runs is signed with the keys committed in
[`examples/conclusive/keys/`](https://github.com/kionowo/nazelo-trust/blob/main/examples/conclusive/keys/),
and the script uses them. They are published on purpose — the enforcer verifies
a permit's signature before it will load it, so an example signed with a private
key is an example only its author can run. For your own runs, `litatoli keygen`
writes your own pair and `pimatika-cli sign-permit` signs with it.

## The result

```text
example.com resolved host-side to 104.20.23.154
allowed  example.com 104.20.23.154:443 -> OPEN
denied   1.1.1.1:443          -> BLOCKED(TimeoutError)
PimaTika (permit blake3:888e6e4b6dc23…) decided:
  ALLOW  https://example.com
  DENY TARGET_NOT_IN_USAGE_CONTRACTS  https://1.1.1.1
run_id: RUN-CONCLUSIVE · exit=0 · PimaTika-decided, naZelo-enforced · sealed → …/examples/conclusive/.run.evidence/chain.jsonl
  assurance: enforced · witness: local-pin · admission: not-required · workload: verified
```

Three bricks, each doing its own job:

- **PimaTika decided**, semantically, from the signed permit: `example.com` ALLOW
  (it is the contract), `1.1.1.1` **DENY** with reason `TARGET_NOT_IN_USAGE_CONTRACTS`
  — a judgement the IP/port layer cannot make. (PimaTika also denies a *contracted*
  target used for the wrong `purpose`/`data_class` with `PURPOSE_MISMATCH` /
  `DATA_CLASS_MISMATCH`.)
- **naZelo enforced** that decision on the wire: the allowed target OPEN, the denied
  one BLOCKED. Not luck — a control run with no sandbox lets both through.
- **Litatoli sealed** both into ONE chain.

## The evidence — one chain, both bricks, verified

[`examples/conclusive/sample-chain.jsonl`](https://github.com/kionowo/nazelo-trust/blob/main/examples/conclusive/sample-chain.jsonl)
is the actual chain from the run above:

```text
seq 1  PIMATIKA_EGRESS_DECISION   (ALLOW example.com)      run_id=RUN-CONCLUSIVE
seq 2  PIMATIKA_EGRESS_DECISION   (DENY  1.1.1.1)          run_id=RUN-CONCLUSIVE
seq 3  nazelo.workload.verified  (probe.py is the code the permit was signed for)
seq 4  sandbox.create
seq 5  sandbox.network.grant      (filter installed)
seq 6  sandbox.exec               (the command ran)
seq 7  sandbox.network.blocked    (enforcer's own drop counts)
seq 8  sandbox.egress.allowed     (enforcer's own allowed-egress volume)
seq 9  sandbox.network.revoke     (filter removed)
seq 10 sandbox.destroy
seq 11 nazelo.workload.output     (the probe's OPEN/BLOCKED, sealed)
seq 12 nazelo.run.sealed
```

Seq 3 comes before anything runs: the BLAKE3 digest of `probe.py`, computed on
the spot, against the `code_digest` the signed permit declares. A different file
would have stopped the run there, with a `nazelo.workload.refused` entry instead.

Seq 8 is the counterpart to seq 7: the enforcer's own count of what it **let
through** per destination (the eBPF `egress_allowed` byte counter), sealed beside
what it **blocked**. Both are the enforcer's observation, not the workload's.

The sandbox lifecycle (seq 4–10) is sealed in **causal order** —
`create → grant → exec → blocked → allowed → revoke → destroy` — whose relative
ordering the `test_deterministic_local_e2e` test asserts directly. Note the tail:
the lifecycle entries are sealed as the run happens, but `nazelo.workload.output`
and `nazelo.run.sealed` (seq 11–12) are sealed by naZelo Trust at **collection
time** — after `destroy`, when it has the retrieved result in hand. So the chain
is not a claim that all twelve entries occurred in strict temporal order; it is a
signed, ordered record whose lifecycle segment matches causality.

```bash
PUB=$(cat examples/conclusive/sample-chain.pubkey)
HEAD=$(cat examples/conclusive/sample-chain.head)
litatoli verify-chain --log-file examples/conclusive/sample-chain.jsonl --expected-pubkey "$PUB" --expected-head "$HEAD"
# → overall_ok: True · pinned-leaf · head pinned (end-truncation would fail)
```

The PimaTika decisions and the naZelo lifecycle are in **one** signed chain, every
entry Ed25519-signed, seq-ordered, prev_hash-linked, pinned to the signer.

The `run_id` is a **structured, signed, queryable** top-level field — not buried
in the payload. One query returns the whole run, across both engines:

```bash
litatoli query --log-file examples/conclusive/sample-chain.jsonl --run-id RUN-CONCLUSIVE
# seq=1..2 … PIMATIKA_EGRESS_DECISION   (the ALLOW and the DENY)
# seq=3..12 … the workload check, the naZelo lifecycle, the enforcer's counts, the output
# 12 entries with run_id=RUN-CONCLUSIVE
```

That is the ADR-0005 correlation key, end to end: PimaTika's semantic decisions
and naZelo's enforcement, selected by one signed field, verifiable in one chain.
