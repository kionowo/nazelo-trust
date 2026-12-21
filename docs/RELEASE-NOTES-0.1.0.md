# naZelo Trust 0.1.0

This is the first pre-1.0 release of naZelo Trust. CLI flags and Python APIs may still change before 1.0. It requires naZelo 0.1.0.

## What is included

- The `nazelo-trust` command: run a command in a naZelo sandbox, decide its outbound traffic from a signed PimaTika permit, and seal what happened into a signed Litatoli chain, correlated by one `run_id`.
- **A `native` preset, the default.** It runs on Linux, macOS and Windows through naZelo's TL1 backend (bubblewrap, Seatbelt, AppContainer): the workspace read-only, no network unless the permit grants it, and writes only to the paths the permit allows. The `dev` and `ci` presets (a writable workspace) and `untrusted` (gVisor) are asked for explicitly; `nazelo-trust presets` lists what the install knows. What each platform can enforce is in naZelo's `docs/NATIVE-EXECUTION.md`; a permit asking for more than the host enforces is refused, not run under less.
- **Sealing on by default, `--no-seal` to opt out.** Sealing refuses to pretend when it cannot seal. `nazelo-trust run --no-seal` runs without a Litatoli chain — the PimaTika permit is still verified and still decides — and its result says that nothing was sealed, keeping the execution failures and the native backend's runtime diagnostics. It cannot be combined with a Litatoli log, an attestation or a witness.
- `nazelo-trust doctor`, which asks the same questions `run` asks and reports per capability what is ready and what stops the rest, `nazelo-trust verify` for a third party, and `nazelo-trust report`, one offline page for one run read back from its chain.
- **`nazelo-trust run --submit`, opt-in.** It hands a sealed run's chain and signed statement to naZelo's hosted service (`https://api.nazelo.dev`, or `--submit-url`) to have it sealed there. Off unless passed; it needs `--intoto` and `--sign`, and a token in `NAZELO_SAAS_TOKEN`. The service takes runs only from an organisation holding a naZelo Critical licence; any other is refused with reason `no_critical_contract`, and the run exits 4. Only evidence is sent; nothing runs on the service.
- With the optional `lisaba_saas_client` package installed, `nazelo-trust account login`, `status` and `logout`. Without it the `account` group is absent and nothing else changes.
- Optional transparency witnesses: Rekor, an RFC 3161 timestamp authority, and SCITT (experimental). A witness is claimed only when its receipt verifies.
- The wheel and sdist of `nazelo-trust`, each listed in `SHA256SUMS`. `pip install nazelo-trust` pulls in `nazelo`, `pimatika` and `pimatika-nazelo` from PyPI; their wheels also come with their own releases (naZelo's and PimaTika's), and `docs/INSTALL.md` says how to install the four together from release files.

## What a run establishes

A sealed run records what the sandbox ran, what the policy decided and what the network filter enforced, in a chain that verifies offline. The chain is kept outside the workspace the command can write. A run whose chain could not be sealed produces no signed statement and exits with code 3; a witness that cannot be reached or does not verify produces no statement and exits with code 5, the chain being sealed either way. Nothing here claims freshness or completeness from a transparency log's index.

## Validation

The native composition runs in CI on macOS (Apple silicon and Intel) and Windows, against naZelo's `main`, with a signed PimaTika permit, sealed and unsealed.

## Requirements

Python 3.12 and naZelo 0.1.0. Sealing needs the `litatoli` binary and its two keys (`litatoli keygen`). Egress enforcement on Linux needs root, the eBPF tooling and the requirements of naZelo's `dev` and `ci` presets; on macOS and Windows the `native` preset denies all network. `nazelo-trust doctor` names what is missing.

## License

The source is available under BUSL-1.1 with the parameters in `LICENSE`; the Change Date is 2030-12-23, when it converts to Apache-2.0. Read the license before using or redistributing the software.

## Verify a download

```sh
sha256sum -c SHA256SUMS --ignore-missing
```
