# A real service, end to end

The conclusive test runs a 30-line probe. This one runs a service: an obstacle
classifier for a robot fleet, with a model, a config, a vendored library and a
collector it reports to. One script takes it from build to attack:

```bash
sudo env PATH="/path/to/litatoli/dir:/path/to/venv/bin:$PATH" ./run.sh
```

This script signs its own permit, so any signing key will do; it uses the one
committed in `examples/conclusive/keys/` unless you pass `LITATOLI_KEY_FILE`
and `LITATOLI_ED25519_KEY_FILE`.

```text
=== 2. run the release
classified 48 readings (0 rejected): 12 clear, 26 caution, 10 stop
sent 48 results to the fleet collector
PimaTika (permit blake3:6d89b87e03358…) decided:
  ALLOW  http://172.18.0.2:40911
  DENY TARGET_NOT_IN_USAGE_CONTRACTS  http://198.51.100.7
  assurance: enforced · witness: local-pin · admission: not-required · workload: verified
=== 3. read the run back as one page
report ok: True | workload: verified | dropped: ['198.51.100.7', '::']
=== 5a. a different model under the same signature
exit 2, refused before launch: workload_identity.dependency_digest
=== 5b. the config pointed at another collector
exit 2, refused before launch: workload_identity.config_digest
```

No internet is needed after the first run. The collector is a local server,
and fleetlog's vendor is a TEST-NET address. The first run downloads numpy and
onnxruntime into `.site-cache/`.

## The service

| part | what it is | in the permit as |
|---|---|---|
| `service/` | `app.py` reads 48 sensor readings, classifies each as `clear`, `caution` or `stop`, and POSTs the results in batches of 16 | `code_digest` |
| `config.json` | the collector's URL, the model's path, the batch size | `config_digest` |
| `vendor/` | `model.onnx`, `fleetlog` (a logging library), and numpy and onnxruntime under `vendor/site` | `dependency_digest` |

The permit has one contract: POST to the collector, at most 64 KB, purpose
`fleet_evidence`, data class `telemetry`. `permit.template.yaml` is that permit
before the script fills in the collector's address and the three digests and
signs it.

## What each step shows

**The library nobody read.** `fleetlog` 2.4 sends a usage report to its vendor
on every flush. It is in the signed dependencies, because it is what the build
pulled in. Signing it says these are the bytes that shipped, not that those
bytes behave. The run still sends nothing there. The permit does not name the
vendor's address, so the filter drops the packets, and the drop is sealed with
the address and the reason. The service never notices: the library swallows
the error, as logging libraries do.

**One page for the run.** `nazelo-trust report` reads the chain back: the three
digests matched, PimaTika allowed the collector and denied the vendor, the
filter dropped the vendor's packets and let 48 results through. The command
exits 0 only because the chain verified against the pinned key and head.

**The same manifest in a cluster.** `pimatika_kubernetes` writes the permit as a
`CiliumNetworkPolicy` and, because the collector here is an address, as a plain
`NetworkPolicy` too: one rule, the collector's address and port, TCP.

**Two attacks, refused before anything runs.** The script copies the release
twice, before the honest run writes into it.

- One byte of `model.onnx` is flipped. The dependency digest no longer matches:
  `workload_identity.dependency_digest`, exit 2.
- The config's collector URL is pointed elsewhere. The config digest no longer
  matches: `workload_identity.config_digest`, exit 2.

Each refusal is sealed (`nazelo.workload.refused`), with both digests, and has
its own page: `report-swapped-model.html`, `report-redirected-config.html`. The
collector receives nothing more.

## What it does not show

- The vendor's address is dropped because the permit does not name it. A library
  that phoned home to the collector itself would get through. The filter knows
  destinations, not intentions, and PimaTika's in-process checks only see
  requests the service routes through it.
- Under TLS the filter sees the address and the port, not the payload.
- The run is `enforced`, not `attested`: that needs a MicroVM backend and an
  external witness on top of the verified workload.
- The policies are written, not applied: no cluster runs in this script.

`tests/test_inference_service_demo.py` runs the script in CI and checks every
line above.
