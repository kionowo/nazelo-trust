# Operating limits & precautions — read before you rely on it

naZelo Trust states, in the code and here, exactly what each control proves and
where it stops. None of the limits below is a defect; each is a boundary you must
know so you neither over-trust a result nor mis-configure a policy. The rule
underneath all of them: **enforcement is real, but read what it actually
observed, not what you hoped it did.**

## 1. Assurance is a ladder — Enforced is not Attested

Each assertion carries an `assurance_class`, DERIVED from facts, never declared:

| Class | Means |
|---|---|
| `imported` | a workload's own self-report — proves nothing on its own |
| `observed` | the enforcer saw it, but did not enforce it |
| `enforced` | the enforcer applied the control (the common, honest result) |
| `attested` | enforced AND proven by an adversarial suite on a hardware-isolated (MicroVM) boundary AND anchored by an external witness AND the program that ran is the one the permit was signed for (`workload: verified`) |

`enforced` is the ceiling for a bwrap/namespace run. `attested` needs the MicroVM
posture + an external witness (Rekor/TSA/SCITT) + a permit run with `--code`, so
that the digests of what ran were recomputed and matched. A run without a permit
has nothing to compare its program with, and stays at `enforced`. If the enforcer acted but its
own evidence could not be read, the run seals `observation_status: unavailable`
and is capped BELOW attested — enforcement still happened, its proof is
incomplete, and the run says so. The same holds for a record the chain did
not take: with `--no-fail-closed` the run goes on past it, lists it under
`evidence lost`, and stays below attested. So does an adversarial probe that
could not run or whose setup failed: it is recorded `inconclusive`, and the
suite does not pass on it.

## 2. Without `--l7`, only destinations are enforced

The kernel filter allows or drops a connection by its destination: host, port
and transport. A permit's `allowed_methods` and `max_payload_kb` reach the traffic
only through the L7 proxy, under `--l7`. Without it, a request to an allowed
host is let through whatever its method or size, and `egress.enforced` says so
in its scope: *request methods and payload sizes were not inspected*.

## 3. TLS is decrypted under `--l7`, and the sandbox must trust the run's CA

Under `--l7`, the proxy **terminates** TLS by default. It makes a certificate
authority for the run, and the sandbox trusts it for that run only. The proxy
then reads each HTTPS request and enforces method, size, body schema, fields and
data class on it, exactly as for cleartext HTTP. It re-encrypts to the real host
and checks that host's certificate against the name the contract signed.

What this asks of the workload:

- **It must read the system trust store.** The sandbox gets one bundle — the
  host's CAs plus the run's — bound over the system bundle and named in
  `SSL_CERT_FILE`, `REQUESTS_CA_BUNDLE`, `CURL_CA_BUNDLE`, `NODE_EXTRA_CA_CERTS`
  and `GIT_SSL_CAINFO`. A client with its own store (a Java keystore, a
  bundled `certifi` that ignores these variables) or one that pins its
  server's key fails its handshake. The connection is refused and the refusal
  sealed; nothing crosses.
- **HTTP/1.1 only.** The proxy offers no HTTP/2, so a client that supports both
  falls back. A client that speaks only HTTP/2 is refused.
- **Trust level 1 only.** The CA is installed by the trust-level-1 sandbox,
  which the `native` and `dev` presets use.

For a workload that cannot meet these, `--l7-tls sni` keeps the host check
alone. The method, size, schema, fields and data class are then inside the
encryption and **not** seen, and each decision is sealed with
`observation_status: unavailable` — never presented as if the semantics were
enforced.

## 4. Body checks (schema, fields, data class) see only the read window

Rate, schema, field allow-list and data-class rules act on the request body the
proxy reads before it decides. A body whose declared `Content-Length` exceeds the
read window is **fail-closed (blocked)** rather than passed unchecked — safe, but
it means very large bodies are refused, not partially inspected.

Every request on a connection is decided on its own — keep-alive and pipelined
HTTP requests, one Modbus, S7 or MQTT frame after another. A request the proxy
cannot split from the next one is refused, not forwarded: `Transfer-Encoding`
(chunked bodies), two `Content-Length` headers, a connection upgrade
(WebSocket), a `CONNECT` tunnel. So is a later request on the same connection
naming another host or port.

## 5. Data-class detection is deterministic, not semantic — and has two escapes

Classification is the DLP approach (deterministic, explainable), by field **name**
and by **value**:

- **By name** — a field named `ssn`/`card_number`/`diagnosis` is classified. A
  field named exotically (`note`, `x`, `field_7`) escapes name matching.
- **By value** — a value that IS a card number (Luhn-valid), a JWT/AWS/PEM key,
  an email or an SSN is caught even in an oddly-named field. It is deliberately
  **conservative** (few false positives), so it can **miss** a value with no
  standard shape. In particular, **`critical` control values have no universal
  value shape** (a valve setpoint is just a number).

**Therefore, for the values that matter most, the real lock is the deterministic
pair — a `body_schema` and an `allowed_fields` allow-list — with the data class
as the semantic net on top, not the sole control.** A vertical can add its own
value shapes via `register_value_matcher`, and any deployment overrides the whole
catalog via `NAZELO_DATA_CLASSES`.

## 6. What leaves the machine is YOUR choice, with a safe default

Exports are **operational, never evidentiary** — the sealed Litatoli chain is the
only source of authority, and a collector/SIEM/log being down never authorises an
action nor turns a proof into a non-proof. See `DISCLOSURE-POLICY.md`:

- **Your own SIEM** (`--otlp`) — you choose the detail (`--otlp-disclosure
  minimal|standard|verbose`), safe default `minimal`.
- **A public transparency log** (Rekor/TSA/SCITT) — commitment only, by design:
  a public log is permanent and world-readable, so content is never sent (and a
  `hashedrekord` is a digest by format anyway).
- **A registry you control** (customer ledger) — the "publish more" path.
- **naZelo's hosted service** (`--submit`) — off unless you pass it. It receives
  the chain and the signed statement, as written, to seal them; it runs nothing.

No secret or credential VALUE is ever emitted by any export.

## 7. JAQ is fail-soft; the base policy always holds

Adaptive containment (drift → tighten) is best-effort **tightening only**. If the
telemetry, the drift check, or the atomic re-attach errors, the run keeps the
signed base permit in full force — JAQ never widens, and a JAQ failure never fails
the run.

## 8. `--l7` interposes TCP contracts reached by name, on their own ports

The proxy listens on every port a signed contract names — 80, 443, 502 — and the
sandbox's hosts file points each contract's name at it. It then connects to the
contract's port at the addresses the name resolved to **before the run**, and to
nothing else: the same host on another port is refused, and a name that
resolves somewhere new during the run is not followed.

Three kinds of contract cannot be put behind the proxy. A run asking for `--l7`
with one of them is refused before it starts (`not_interposable`), with each
offending target named:

- a UDP contract (CoAP, BACnet/IP) — the proxy speaks TCP;
- a literal address (`modbus://10.0.0.5`) — only a name can be pointed at the
  proxy, so the workload's connection would never reach it;
- two contracts on one port whose protocol carries no host name (Modbus, S7,
  MQTT) — the proxy could not tell which one a connection is for.

Run those without `--l7`: the kernel filter still holds their destination.

**An encrypted OPC UA channel is relayed unless the contract asks otherwise.**
Relayed, the boundary holds — it is the channel the contract allowed — and each
request is sealed `observation: unavailable`, because the service it asks for is
inside the ciphertext. A contract that wants its `allowed_methods` enforced on
such a channel says `terminate_channel: true`, and the proxy then holds the
channel's keys on both sides and decides every request. Two things have to come
with it, or the run is refused before it starts (`unterminable_channel`), with
each offending target named:

- `server_thumbprints`, the SHA-1 of the server's DER certificate. The proxy
  opens a channel of its own to the server, and this is what tells it which
  server: it reads the certificate off the server's endpoints and keeps it only
  if the thumbprint matches;
- a security policy the proxy opens — `Basic256Sha256`,
  `Aes128_Sha256_RsaOaep`, `Aes256_Sha256_RsaPss`. A contract allowing only the
  two the standard deprecates gets them relayed, never terminated.

The workload's client must hold the proxy's certificate where it would hold the
server's. A client configured with no certificate gets it by itself: it asks
the server for its endpoints and the proxy answers with its own certificate,
which is what the standard has a client do. For a client configured the
stricter way, with the certificate pinned up front, the run writes it into the
sandbox three times over — a trust list in the layout OPC 10000-12 Annex F.1
recommends (`NAZELO_OPCUA_TRUST_STORE`), and the bare certificate as DER and
PEM (`NAZELO_OPCUA_SERVER_CERT`, `NAZELO_OPCUA_SERVER_CERT_PEM`). There is no
`SSL_CERT_FILE` in OPC UA, so which one the client reads is the workload's
part. A client that still holds the real server's certificate is refused, not
relayed.

A contract that names `security_policies` without `None` still admits the clear
channel a client discovers on, because a client with no certificate has no
other way to ask for one — and that channel carries the discovery services
alone. Any other service on it is refused.

And the limit that comes with termination: a session is bound to the
certificates the two ends exchanged, and each end now exchanges the proxy's, so
**the server authenticates the proxy, not the workload**. What pins the workload
is `client_thumbprints`, and every decision seals it. An x509 or issued user
token cannot cross, and is refused by name.

## 9. A permit filesystem section replaces the preset's filesystem

The `dev` and `ci` presets give the workload the whole workspace, read-write. A
permit that declares a `filesystem` section takes that grant away: the workload can
read and write exactly the paths the permit lists, plus read the files `--code`,
`--config` and `--dependencies` name. When the permit does not list the workspace
(or a directory above it), the command starts in `/tmp` — give it absolute
paths.

## 10. An empty approval store admits nothing

`--approved-certs` turns the admission gate on. A store with no approval in it
refuses every run before it starts; it does not turn the gate off.

## 11. Cooperative controls state that they are cooperative

The agent-action gate and the SDK action token are **cooperative** (no valid
token, no action) — enforced by the runtime that admits the action, not by a
kernel. They are labelled as such; they are not a substitute for a network/kernel
boundary, they are the layer above it.

A `nazelo-trust run` does not route the workload's own actions through the gate.
It probes the gate the permit builds — every declared class authorises, an
undeclared class and an unapproved HITL class are refused — and seals that as
`actions.gate.checked`, **Observed**. It never carries an `actions.enforced`
claim: nothing held the workload's actions to the permit during the run.

---

For the formal model of what a run proves see `EVIDENCE-CONTRACT.md`, and for
what leaves the machine see `DISCLOSURE-POLICY.md`.
