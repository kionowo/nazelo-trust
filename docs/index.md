# naZelo Trust

**Run critical software through the trust stack, get proof.**

naZelo Trust runs your command in an isolated sandbox, decides what it may send
out from a signed policy, and seals what happened into a signed evidence
chain — one command, correlated by one `run_id`.

Three engines, one guarantee: PimaTika decides egress from a signed manifest,
naZelo enforces the decision, Litatoli seals the evidence. Each is separately
sellable; this package is the composition, and it is free.

## Start here

- **[Installing](INSTALL.md)** — the four moving parts, in order, and
  `nazelo-trust doctor`, which tells you what is still missing
- **[Getting started](GETTING-STARTED.md)** — a sealed run, a permit-governed run
  with an ALLOW and a DENY, and verifying the chain offline
- **[The conclusive test](CONCLUSIVE-TEST.md)** — the committed, reproducible
  three-brick end-to-end run

## Before you rely on it

Read these two before trusting a result. They are where the guarantee stops.

- **[Operating limits](OPERATING-LIMITS.md)** — what each control proves and
  where it stops: `enforced` is not `attested`, what TLS hides, and how
  data-class detection is evaded
- **[Disclosure policy](DISCLOSURE-POLICY.md)** — what leaves the machine.
  Your choice, with a safe default; read it before enabling any export

## Contracts

- **[Evidence contract](EVIDENCE-CONTRACT.md)** — the canonical model of what
  naZelo Trust proves
- **[Integration contract](INTEGRATION-CONTRACT.md)** — what the three
  engines guarantee together, what they need, and what they do not do. Proven
  by the composition job, run on demand and on every release tag, against
  whatever revision each engine is at

## Licence

Business Source License 1.1 — source-available, not open source. Read, build,
run in production and audit it; you may not offer a third party a hosted or
managed service that runs their software through the trust stack, or embed it
in a product that competes with it. On the Change Date, 2030-12-23, it converts
to the Apache License 2.0. The terms are in
[`LICENSE`](https://github.com/kionowo/nazelo-trust/blob/main/LICENSE).

For alternative arrangements: <support@nazelo.dev>
