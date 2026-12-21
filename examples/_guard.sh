# Shared guards for the naZelo Trust example runners. Source, don't execute.

# Point an example at the keys committed beside its permits.
#
# The permits in examples/conclusive are signed with that pair, and the enforcer
# verifies a permit's MAC with the shared key before it will load one — so without
# this an example runs only on the machine that signed it, which is no example
# at all. `examples/conclusive/keys/README.md` says why they are published and
# what to use for a real run. A caller who sets a key keeps it; for an example
# that signs its own draft (examples/ci, examples/inference-service) any key
# does, and this is simply the one that is always there.
use_example_keys() {
  local keys="$1/examples/conclusive/keys"
  [[ -d "$keys" ]] || return 0
  if [[ -z "${LITATOLI_SIGNING_KEY:-}${LITATOLI_KEY_FILE:-}" ]]; then
    export LITATOLI_KEY_FILE="$keys/example-signing.key"
    echo "signing key: the published example key ($LITATOLI_KEY_FILE)"
  fi
  if [[ -z "${LITATOLI_ED25519_KEY:-}${LITATOLI_ED25519_KEY_FILE:-}" ]]; then
    export LITATOLI_ED25519_KEY_FILE="$keys/example-ed25519.key"
  fi
}

# Refuse an empty or dangerous NAZELO_TRUST_WS before we `rm -rf` it.
validate_ws() {
  local ws="$1" repo="$2"
  case "$ws" in
    ""|"/"|"/root"|"/home"|"$HOME"|"/usr"|"/etc"|"/var"|"/workspace")
      echo "refusing unsafe NAZELO_TRUST_WS='$ws'" >&2; exit 2;;
  esac
  [[ "$ws" = /* ]] || { echo "NAZELO_TRUST_WS must be an absolute path: '$ws'" >&2; exit 2; }
  case "$ws" in
    "$repo"|"$repo"/) echo "refusing NAZELO_TRUST_WS = the repository root" >&2; exit 2;;
  esac
}

# Record the chain's head into a durable receipt OUTSIDE the chain directory, at
# seal time. Verifying against a head recomputed from the chain proves only that
# litatoli compares heads; pinning a receipt recorded at seal time is what
# catches truncation SINCE sealing.
record_head_receipt() {
  local chain="$1" receipt="$2"
  python3 - "$chain" > "$receipt" <<'PY'
import sys, json
last = [l for l in open(sys.argv[1]) if l.strip()][-1]
print(json.loads(last)["blake3_signature"])
PY
  echo "head receipt: $receipt = $(cat "$receipt")"
}

# Verify a chain strictly: a non-zero exit OR overall_ok:false both fail the run.
verify_chain_strict() {
  local chain="$1" pub="$2" receipt="$3" json="$4"
  if ! litatoli verify-chain --log-file "$chain" --expected-pubkey "$pub" \
       --expected-head "$(cat "$receipt")" > "$json" 2>"${json}.err"; then
    echo "VERIFY FAILED — verify-chain exited non-zero:" >&2; cat "${json}.err" >&2; exit 1
  fi
  python3 - "$json" <<'PY'
import sys, json
d = json.load(open(sys.argv[1]))
if d.get("overall_ok") is not True:
    print("VERIFY FAILED — overall_ok is not True:", d.get("overall_ok"), file=sys.stderr)
    sys.exit(1)
m = d.get("metrics", {})
print("overall_ok:", d["overall_ok"], "|",
      {k: m.get(k) for k in ("ed25519_signed", "total_entries", "trust_mode")})
PY
}
