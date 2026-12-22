# Reporting a vulnerability

Email **security@kionowo.com**. Please do not open a public issue for a
vulnerability: the first people to read it would be the ones best placed to use
it.

Tell us what you did, what happened, and what you expected. The command, the
preset, the chain and the statement it produced are worth more than a
description. Reproduce it on your own machine — `docs/GETTING-STARTED.md` runs
and verifies a first sealed run. **Do not test against `api.nazelo.dev` or
`api.litatoli.dev`**: they hold other people's evidence, and we cannot tell
your probe from an attack.

We will acknowledge your report, tell you whether we can reproduce it, and say
what we intend to do. If we disagree that it is a vulnerability we will say why
rather than go quiet. We have no bounty programme and will not pretend
otherwise; we will credit you in the release notes if you want to be named.

## What this covers

The `nazelo-trust` package and command in this repository. The engines it
composes — naZelo, PimaTika and Litatoli — have their own `SECURITY.md`; a
report about one of them goes to the same address. The latest release is the
only version that gets fixes.

## What is in scope, and what is already known

In scope: a run reported or verified at a higher assurance than its evidence
supports; a statement that claims more than its facts and is still accepted by
`nazelo-trust verify`; a run that should have failed closed and did not; egress
in a composed run beyond what the permit allowed.

Not a vulnerability, because it is how the composition is built and documented:

- **A sealed run proves that the producer's key recorded it, unedited — not
  that it executed.** Every sealed run says `basis: "producer_reported"` for
  that reason. `docs/EVIDENCE-CONTRACT.md` and `docs/OPERATING-LIMITS.md` state
  what is and is not proven, and a limitation stated there is not a new finding.
- **The composition runs on the host it protects.** Whoever controls that host
  can run the workload without it.
- **The code is source-available, not open source.** Reading it is allowed. The
  licence (`LICENSE`, BUSL-1.1) governs what you may do with it, and a licence
  question is not a security report — use the same address and say so.

## Keys and secrets

If you believe one of our keys or secrets has leaked — a signing key, a token
in a log — say so in the first line of the email. That is the one case where we
would rather be woken up.
