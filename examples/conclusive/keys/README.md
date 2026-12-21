# The keys the examples are signed with — published, on purpose

`example-signing.key` and `example-ed25519.key` are in this repository, so
everybody who clones it has them. **They prove nothing about who signed a permit.**

They are here because of what the enforcer does: before PimaTika will load a
permit it verifies the permit's keyed-BLAKE3 MAC, and that needs the shared signing
key. Signing the examples with a key only we hold therefore made every example
unrunnable for everybody else — `nazelo-trust run --permit permit.signed.yaml`
answered *"PimaTika refused the permit (bad signature, or no signing key)"*, which
reads like a broken product and was a missing file. An example nobody can run
is not an example.

`cat` either file and it says so: both begin with the ASCII sentence
`nazelo-trust example key: public` / `nazelo-trust example seed: PUBLI`.

| file | what it is |
|---|---|
| `example-signing.key` | 32 bytes, the keyed-BLAKE3 MAC key (`LITATOLI_KEY_FILE`) |
| `example-ed25519.key` | 64 bytes, seed + public key, for the dual signature (`LITATOLI_ED25519_KEY_FILE`) |
| `example-ed25519.pub` | the public half in hex — what `--expected-pubkey` pins |

## For a real run, make your own

```bash
litatoli keygen        # writes ~/.config/litatoli/{signing.key,ed25519.key}
```

That is what every command outside this directory tells you to use, and what
the documentation means by "the litatoli keys". Nothing in the product defaults
to the keys here: `examples/conclusive/run.sh` falls back to them because it is
the example, and it prints which key it used.

## The half that needs no key at all

The Ed25519 dual signature is verifiable by anybody, with no secret — which is
the point of having it:

```bash
pimatika-cli verify-permit-ed25519 \
  --permit ../permit.signed.yaml \
  --expected-pubkey "$(cat example-ed25519.pub)"
```

An auditor checks a customer's permit exactly that way, against the customer's own
published key. The MAC key is the enforcer's, not the auditor's.
