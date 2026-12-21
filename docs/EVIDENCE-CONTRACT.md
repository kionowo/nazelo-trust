# naZelo Trust — Evidence Contract (v0.1-draft)

The **canonical, format-agnostic model of what naZelo Trust proves.** Wire
formats (native bundle, in-toto, EAT, SCITT) are **projections** of this model.
This document is the invariant; everything downstream — emitters, verifier,
witness, admission policy — implements it.

It is a *contract*, not prose: an emitter that cannot fill a required field, or a
class it cannot substantiate, MUST refuse to emit, not emit a weaker claim under
a stronger name.

---

## 0. The one rule

> **Evidence attests only what a controlled boundary observed.**
> An absence of a record is never evidence of absence in the system.
> Anything not understood is **refused** (fail-closed), and the refusal is itself
> observed evidence — not a gap.
> **Assurance is declared and validated, never inferred.**

Corollary: re-sealing data a system emitted about itself (a log, a trace, a
decision-log) proves *content integrity since sealing* and nothing more. It never
becomes proof of enforcement or of completeness. Doing so is the exact
half-solution this contract exists to forbid.

---

## 1. Four non-fungible assurance classes

| Class | Definition | Proves | Does NOT prove |
|---|---|---|---|
| **Imported** | Data produced by a system about itself, then sealed. | The content is intact since the seal. | That the events are complete; that anything was enforced; that an absence is real. |
| **Observed** | A fact witnessed by a controlled boundary the workload does not control. | The boundary saw this. | That the boundary also *blocks*; posture; external durability. |
| **Enforced** | A fact witnessed by the component that authorizes/blocks. | The enforcer decided AND acted, and saw the result. | Durability against an operator who rewrites the record. |
| **Attested** | Enforced **and** a scoped posture attestation **and** an external witness **and** a workload checked against the permit. | Enforcement under a declared, attacked perimeter, anchored outside the host. | Anything outside the declared perimeter (root/kernel/hypervisor compromise). |

**Non-fungibility rule.** A lower class NEVER becomes a higher one by re-sealing,
aggregation, correlation, or the passage of time. `assurance_class` is *validated*
against the fields below, never asserted by the producer.

---

## 2. The canonical Assertion

Every assertion carries these fields. A missing required field ⇒ refuse to emit.

| Field | Meaning |
|---|---|
| `assertion_type` + `version` | e.g. `egress.blocked/1`, `posture.isolation/1`, `policy.decision/1`, `certification.ghost/1`. |
| `subject` | What it is about: `{artifact_digest?, run_id, tenant, app}`. |
| `source_identity` | Who observed/produced it: `{component, key_id}`. |
| `observation_mode` | **How the fact was captured**: `imported` \| `observed` \| `enforced`. (`attested` is **not** a capture mode — it is an `assurance_class` reached only via a scoped posture attestation + external witness; see §1.) |
| `assurance_class` | One of §1 — **derived and checked**, not declared. |
| `completeness_scope` | The population over which this is complete, in words a verifier can test (e.g. `"all packets on veth0 during run"`), or the explicit sentinel `none` (an Imported sample proves no absence). **`unknown` is refused, never defaulted.** |
| `enforcement_status` | `enforced` \| `observed-only` \| `not-applicable`. |
| `policy_digest` | The signed permit/policy in force, or `null` + reason. |
| `artifact_digest` | The workload artifact, or `null` + reason. |
| `witness_status` | `none` \| `local-pin` \| `local-witness:<witness_id>` \| `external:<witness_id>`. A witness whose key is held on the producer's host (`FileWitness`) is `local-witness`: its signature is real, and it is no external witness. Only an independently operated one — a transparency log, a SCITT service, a TSA, a registry the customer runs — is `external`. |
| `run_id` | Correlation key across all three engines (ADR-0005). |
| `sealed` | Chain `seq` / `prev_hash` + signature (integrity). |

**Every assertion is the run's.** The verifier and the receipt reader refuse
an assertion naming another `run_id`, or an `artifact_digest` / `policy_digest`
other than the statement's (`assertion_foreign`), and a statement whose shape is
not the one above — a field missing or of the wrong type — before reading it
(`statement_unreadable`). The adversarial probes run before the chain head is
read, each in a sandbox of its own under its own correlated run, with a grant
of its own sized for it and a filter whose events are the probe's. Each
probe carries how far it got in `stage`: `not_started` (its backend could not
be built — a grant about to expire — so no sandbox exists; `started: false`),
`setup_failed` (its sandbox was begun, possibly sealing `sandbox.create`, and
its setup failed before the probe printed anything) or `ran`. The first two
are recorded `inconclusive` with their error, and the suite fails closed on
them. Each result is sealed in the main run as `nazelo.adversarial.probe`; a
record the chain does not take marks its probe `sealed: false` in the
statement, fails the suite, keeps the run below `attested`, and is named by
`nazelo-trust run`. The
reader matches those records one to one with the statement's probes — a
recorded probe the statement leaves out, a breach among them, refuses the
run — compares probe, boundary and outcome, and derives which probes decide
from their boundary and the verified backend rather than reading the flag. It
checks every probe that ran as a lifecycle of its own on the run's backend and
trust level (probes of another boundary prove nothing about this one), accepts
a probe that never started with no lifecycle, one whose setup failed with a
lifecycle cut short — at most one `sandbox.create`, one `sandbox.exec` and one
end (`sandbox.destroy` or `sandbox.teardown.degraded`), on one sandbox, in that
order — and one marked `sealed: false` with no record, each under a ceiling
below `attested` only; a probe reporting `blocked` or `breach` always needs its
whole lifecycle. It counts drops for the run's own sandbox only, and checks each security assertion against the
event it stands on (`egress.enforced` ↔ `sandbox.network.grant` for the run's
sandbox, `protocol.enforced` ↔ `sandbox.protocol.blocked`, `l7.enforced` ↔
`sandbox.l7.decision`, `actions.gate.checked` ↔ `nazelo.action.gate.blocked`,
`workload.output` ↔ `nazelo.workload.output`).

**The effective policy is sealed beside PimaTika's.** When the signed service
graph refuses a target PimaTika allowed, the run seals
`nazelo.policy.effective` — the target, `allowed: false`, the reason, and
PimaTika's own verdict — in its chain, after PimaTika's decision, and refuses
to start when one cannot be sealed; the report shows the target refused,
PimaTika's ALLOW beside it.

**A run that announces `attested` writes assertions that are.** Its
independent witness is known before it cosigns, so each `enforced` assertion
whose evidence was complete is derived again with that witness, before the
statement the witness commits to is built; the receipt is still checked by
the verifier, against the key the relying party pins.

**Derivation of `assurance_class` (the validator, not the producer, decides):**
- `attested` ⟺ `enforcement_status=enforced` ∧ a `posture.isolation` assertion is
  present for the run ∧ `witness_status=external:*`.
- A **run** reaches an `attested` ceiling only if, in addition: its embedded
  witness receipt comes from an independent witness and verifies against the
  key the relying party pins (a `FileWitness` receipt is refused); its
  statement carries an `adversarial` section whose probes — at least one
  decisive, every decisive one `blocked`, every one at stage `ran` with its
  record sealed, each run under its own run
  `<run_id>.probe-<n>-<name>` — re-derive a pass, beside the
  `posture.isolation` the suite attacked, a `posture.adversarial` assertion
  and an enforcement observation (an
  `enforced` assertion that is not a posture); and its statement
  carries `workload_status: verified`: the digests of the code (and of the
  config and dependencies, when given) were recomputed before launch and equal
  the ones the signed permit declares. The verifier refuses an `attested` ceiling
  without it.
- `enforced` ⟺ `enforcement_status=enforced` (witness local or none).
- `observed` ⟺ `observation_mode=observed`.
- `imported` ⟺ `observation_mode=imported`; `completeness_scope` is forced to
  `none` regardless of what the producer claims.

---

## 3. Fail-closed rules

1. **Unknown ⇒ denied.** An unparsed IP family, protocol, extension header or
   field is *blocked*, and the block is Observed/Enforced evidence — never an
   unmonitored gap. Coverage gaps are gaps in *proof breadth*, never in security.
2. **`completeness_scope` is mandatory and explicit.** No default. A producer that
   cannot state its scope cannot emit.
3. **Imported never carries absence.** Its `completeness_scope` is always `none`.
4. **Assurance is checked, not trusted.** The verifier recomputes
   `assurance_class` from the fields; a mismatch fails verification.
5. **A record counts once it is in the chain.** With `--no-fail-closed` the
   Litatoli recorder answers `verified` for an entry it could not seal, so the
   run goes on; its answer also carries `persisted: false`. The run lists every
   such event in `evidence_lost`, `nazelo-trust run` prints them, and any one
   keeps the ceiling below `attested`. The final `nazelo.run.sealed` marker
   counts as sealed only when it is persisted.

---

## 4. The certification → deployment binding

*The Ghost/twin is worth exactly this and no more.*

A Ghost-twin certification is an `Enforced`/`Attested` assertion whose `subject`
is the tuple **(`artifact_digest`, `policy_digest`, `posture_profile`, `backend`)**.

**Production admission MUST refuse to run** unless a matching certification exists
covering **all** of: `artifact_digest` **and** `policy_digest` (permit) **and**
`posture_profile` **and** (where the guarantee depends on it) `backend`. Binding
the binary digest alone is insufficient — *test under policy A, deploy under
policy B* is refused. This tuple binding is carried by **in-toto** (digest-bound
subjects).

The twin proves the behaviour of the **tested binary under the tested policy**.
It says nothing about a different binary or a different policy — hence the refusal
is the mechanism, not a label.

---

## 5. Projections (emitters)

The canonical core is the invariant. Emitters, in order of maturity to target:

1. **Native Litatoli bundle** — chain + signatures.
2. **in-toto** attestation, predicate `runtime-enforcement/vX` — **first interop
   rail**; digest-bound subjects carry §4.
3. **EAT** (RFC 9711) profile `nazelo-posture/v1` — posture as RATS claims, a
   **defined profile**, not ad-hoc claims. (RATS model: the value depends on the
   attester, its key protection and the verifier's policy — stated, not assumed.)
   **Built (2026-08-18):** `nazelo_trust.eat` projects the statement into an
   EAT-as-JWT (EdDSA, same key as the chain); `eat_nonce` is the sealed chain
   head, so the token points back at the authoritative evidence. Emitted by
   `run --eat`, checked by `verify --eat` (signature + claims match the
   statement). This is the clean base a later TRACE profile builds on.
4. **SCITT** — behind a **Witness interface only** (§6). The core never depends on
   the moving IETF draft; SCITT is an adapter to a real transparency service.

**Verifier**: standalone, verifies native + in-toto + EAT. A relying party
verifies **without our runtime**. The verifier and the public test vectors are
published with the source; commercial value stays in naZelo, the policies, the
integrations and the managed trust service.

---

## 6. The witness

A witness is a **replaceable trust anchor**. It vouches, **outside the host**,
that a run's head existed — and the relying party **chooses** its anchor. Two
kinds implement the same `Witness` interface:

- **`FileWitness`** (`self-signed`) — a self-hosted Ed25519 key co-signs
  `{log_id, seq, head, observed_at, witness_key_id}`. Third-party *verifiable*,
  but the key is the producer's own: it bounds *when* off-host, it does not make
  the anchor independent.
- **`RekorWitness`** (`transparency-log`) — an **independent** log (Rekor
  protocol; a customer's own PRIVATE/self-hosted instance, a staging, or the
  public log — only the URL changes) returns a receipt signed by **its** key,
  with a Merkle **inclusion proof** that the entry is in the tree.
  `verify_transparency_receipt` checks, **against the log's key, not ours**:
  that the log id is that key's digest, the Signed Entry Timestamp, that the
  stated time is the `integratedTime` it signs, and the RFC 6962 proof against
  the log's **signed checkpoint** (tree size and root) — a root that is only
  in the same response proves nothing. This is what makes "external" mean
  "not us".
- **`ScittWitness`** (`scitt`, **experimental**) — a SCITT Transparency Service
  (draft-ietf-scitt-architecture-22) returns a COSE_Sign1 **Receipt** with an
  RFC 9162 inclusion proof (draft-ietf-cose-merkle-tree-proofs-18).
  `verify_scitt_receipt` applies the proof to the leaf → root, then verifies the
  Receipt's COSE signature over that root (its payload may be detached) against
  the TS key. Registration follows SCRAPI whether the service answers at once
  or queues the statement. Proven against a reference service only: the run
  needs the service's key pinned.
- **`TsaWitness`** (`rfc3161-tsa`) — an RFC 3161 Time-Stamp Authority returns a
  signed token vouching that the hash existed at a time it fixes.
  `verify_tsa_receipt` requires an `id-ct-TSTInfo` content (as signed), a
  SHA-256 imprint, the stated time equal to the token's `genTime`, and a CMS
  signature with SHA-256 or stronger (SHA-1 is refused); the producer also
  requires the request's nonce back. No inclusion (a TSA is not a log), but an
  auditor-recognised independent time, composable with a log.
- **`HttpLedgerWitness`** (`internal-ledger`) — the **customer's own**
  append-only registry (an HTTP service, not the local `FileWitness`). Each
  entry is hash-chained and signed by the registry's key; `verify_ledger_receipt`
  checks the chain and the signature against that key. For a buyer who trusts
  only their own infrastructure.

Every network anchor logs only a **commitment** (`sha256(head)`); the relying
party supplies the key it trusts, so each customer picks its own registry.

**The producer claims a witness only once its receipt verifies** — with the
same code a relying party runs, against `--witness-trusted-key` or else the
key the anchor presents. A witness that cannot be reached, refuses, or returns
a receipt that does not verify leaves the run sealed with no witness claimed,
writes no statement, and exits 5. A receipt proves a head existed **by** the
time the anchor signed; no anchor here proves a head is the **latest** one.

**Privacy by construction.** Only a **commitment** — `sha256(head)` — is logged,
never attestation content. The log, public or not, learns nothing about what ran
or how; a party holding the original recomputes the hash and checks inclusion.
The relying party supplies the log key it trusts, mirroring "each customer picks
its own registry".

Without an external witness, the strongest attainable class is **Enforced**,
never Attested. The `--expected-head` pin is a `local-pin` — **not** an
inclusion proof.

---

## 7. Engine contributions → classes

| Engine | Assertions | Class it can reach |
|---|---|---|
| **PimaTika** | `policy.decision` (signed permit, decision + reason) | input to Enforced |
| **naZelo** | `egress.blocked`, `exec.sealed`, `posture.isolation` — what the enforcer saw; **posture scoped to the WORKLOAD** (setup privileges declared *separately*, never conflated) | Observed / Enforced |
| **Litatoli** | seal + chain (+ witness) | integrity; Attested only with an external witness |

---

## 8. Non-goals (honest scope, v0.1)

- **Does not protect real PLCs.** The credible first product is: *independent
  proof that a vendor's software/agent, run in a simulated, governed critical
  environment, emitted no forbidden protocol operation* — bound to deployment by
  §4. Production runtime enforcement comes after.
- **Does not prove workload self-declarations.** `workload.output` is at best an
  **Imported** record; it is excluded from Enforced/Attested and never treated as
  a result.
- **Out of model:** root / kernel / hypervisor compromise. The declared perimeter
  is stated in every `posture.isolation` assertion, so a verifier judges the proof
  against a named boundary, not a slogan.

---

*Status: v0.1-draft. This contract is frozen before emitters are built; emitters
and the verifier implement it, not the reverse.*
