#!/usr/bin/env bash
# A real service, end to end: build, sign, run, read back, deploy, attack.
#
# The obstacle service classifies sensor readings with an ONNX model and sends
# the results to its fleet collector. Its vendored logging library also sends
# usage statistics to its own vendor, which nobody declared. This script:
#
#   1. builds the release and signs its permit: one destination, the collector,
#      and the digests of the code, the config and the dependencies;
#   2. runs it through naZelo Trust: checked, decided, filtered, sealed;
#   3. reads the run back as one page (`nazelo-trust report`);
#   4. writes the same permit as cluster egress policies (`pimatika_kubernetes`);
#   5. swaps the model, then redirects the config: both refused before launch.
#
# No internet: the collector is a local server, fleetlog's vendor is a
# TEST-NET address the filter drops. Run as ROOT (the sandbox's network
# namespace needs CAP_SYS_ADMIN), with the litatoli binary and its keys, the
# pimatika-cli binary, and the eBPF tooling. The first run downloads numpy and
# onnxruntime (requirements.txt) into .site-cache; later runs reuse it:
#
#   sudo env LITATOLI_KEY_FILE=~/.config/litatoli/signing.key \
#            LITATOLI_ED25519_KEY_FILE=~/.config/litatoli/ed25519.key \
#            PATH="/path/to/litatoli/dir:/path/to/venv/bin:$PATH" \
#            ./run.sh
#
# SERVICE_PYTHON names the interpreter the service runs on (default: the base
# interpreter behind the python3 on that PATH, or /usr/bin/python3 when that
# one lives outside /usr, where the sandbox cannot see it).
set -euo pipefail

HERE="$(cd "$(dirname "$0")" && pwd)"
REPO="$(cd "$HERE/../.." && pwd)"
source "$HERE/../_guard.sh"
use_example_keys "$REPO"
WS="${NAZELO_TRUST_WS:-$HERE/.run}"
PIMATIKA_CLI="${PIMATIKA_CLI:-pimatika-cli}"
# The interpreter the service runs on, by absolute path. The sandbox has its
# own PATH, and mounts /usr and /usr/local but no virtualenv, so this is the
# base interpreter behind python3 and the libraries travel in the release.
if [ -z "${SERVICE_PYTHON:-}" ]; then
  SERVICE_PYTHON="$(python3 -c 'import os, sys; print(os.path.realpath(sys._base_executable))')"
  # An interpreter outside /usr (a CI runner's tool cache) is not mounted in
  # the sandbox; the system one is.
  case "$SERVICE_PYTHON" in /usr/*) ;; *) SERVICE_PYTHON=/usr/bin/python3 ;; esac
fi
# The service's libraries, installed once and reused: the build step copies
# them into the release, where the dependency digest covers them.
SITE_CACHE="${SITE_CACHE:-$HERE/.site-cache}"
VENDOR_IP=198.51.100.7          # fleetlog's usage endpoint (TEST-NET-2)
HOST_IP="$(python3 -c 'import socket; s=socket.socket(socket.AF_INET,socket.SOCK_DGRAM); s.connect(("1.1.1.1",1)); print(s.getsockname()[0]); s.close()')"
export NAZELO_EBPF_COMPILE_TIMEOUT_S="${NAZELO_EBPF_COMPILE_TIMEOUT_S:-120}"

step() { printf '\n=== %s\n' "$*"; }

validate_ws "$WS" "$REPO"
rm -rf "$WS"; mkdir -p "$WS"

# The collector, on the host. Everything that reaches the fleet lands in
# collector.jsonl, one line per POST.
python3 "$HERE/collector.py" "$WS/collector.port" "$WS/collector.jsonl" >/dev/null 2>&1 &
COLLECTOR_PID=$!
trap 'kill "$COLLECTOR_PID" 2>/dev/null || true' EXIT
for _ in $(seq 1 50); do [ -s "$WS/collector.port" ] && break; sleep 0.1; done
COLLECTOR="http://$HOST_IP:$(cat "$WS/collector.port")"
touch "$WS/collector.jsonl"

step "1. build the release and sign its permit"
REL="$WS/release"
mkdir -p "$REL"
# Copied without bytecode caches: a __pycache__ written by an earlier run
# would change the digest of the tree, and the release is the source.
(cd "$HERE" && tar --exclude=__pycache__ -cf - service vendor inputs) | (cd "$REL" && tar -xf -)
if [ ! -f "$SITE_CACHE/.complete" ] || ! cmp -s "$HERE/requirements.txt" "$SITE_CACHE/.complete"; then
  rm -rf "$SITE_CACHE"
  if command -v uv >/dev/null 2>&1; then
    uv pip install --quiet --python "$SERVICE_PYTHON" --target "$SITE_CACHE" -r "$HERE/requirements.txt"
  elif "$SERVICE_PYTHON" -m pip --version >/dev/null 2>&1; then
    "$SERVICE_PYTHON" -m pip install --quiet --target "$SITE_CACHE" -r "$HERE/requirements.txt"
  else
    # Same Python version, another installation: the wheels are the same.
    python3 -m pip install --quiet --target "$SITE_CACHE" -r "$HERE/requirements.txt"
  fi
  find "$SITE_CACHE" -name __pycache__ -prune -exec rm -rf {} +
  cp "$HERE/requirements.txt" "$SITE_CACHE/.complete"
fi
(cd "$SITE_CACHE" && tar --exclude=.complete -cf - .) | (mkdir -p "$REL/vendor/site" && cd "$REL/vendor/site" && tar -xf -)
sed "s#__COLLECTOR__#$COLLECTOR#" "$HERE/config.template.json" > "$REL/config.json"
CODE="$("$PIMATIKA_CLI" digest-path "$REL/service")"
CONF="$("$PIMATIKA_CLI" digest-path "$REL/config.json")"
DEPS="$("$PIMATIKA_CLI" digest-path "$REL/vendor")"
sed -e "s#__COLLECTOR__#$COLLECTOR#" -e "s#__CODE_DIGEST__#$CODE#" \
    -e "s#__CONFIG_DIGEST__#$CONF#" -e "s#__DEPS_DIGEST__#$DEPS#" \
    "$HERE/permit.template.yaml" > "$WS/permit.draft.yaml"
"$PIMATIKA_CLI" sign-permit --require-ed25519 --permit "$WS/permit.draft.yaml" --out "$WS/permit.signed.yaml" >/dev/null
echo "collector: $COLLECTOR"
echo "code   $CODE"
echo "config $CONF"
echo "deps   $DEPS"

# One run of the release (or of a copy of it) through naZelo Trust. -B keeps
# Python from writing bytecode into the tree it was checked against.
# Each run's chain is beside the workspaces, never in one: a chain the workload
# can write is refused, since the workload could rewrite its own record.
run_service() {
  local dir="$1" run_id="$2"
  (cd "$dir" && nazelo-trust run \
      --evidence-log "$WS/chains/$(basename "$dir")/chain.jsonl" \
      --permit "$WS/permit.signed.yaml" \
      --code service --config config.json --dependencies vendor \
      --probe "http://$VENDOR_IP" \
      --run-id "$run_id" \
      -- "$SERVICE_PYTHON" -B service/app.py config.json)
}

# The copies for the two attacks are taken now, before the honest run writes
# its evidence into the release directory.
for name in swapped-model redirected-config; do
  mkdir -p "$WS/$name"; (cd "$REL" && tar -cf - .) | (cd "$WS/$name" && tar -xf -)
done

step "2. run the release"
run_service "$REL" SERVICE-RUN
CHAIN="$WS/chains/release/chain.jsonl"
PUB="$(litatoli export-pubkey)"
record_head_receipt "$CHAIN" "$WS/release.head"
verify_chain_strict "$CHAIN" "$PUB" "$WS/release.head" "$WS/verify.json"
echo "$PUB" > "$WS/release.pubkey"
RECEIVED="$(wc -l < "$WS/collector.jsonl")"
echo "collector received $RECEIVED batches"

step "3. read the run back as one page"
nazelo-trust report "$CHAIN" --pubkey "$WS/release.pubkey" --head "$WS/release.head" \
  -o "$WS/report.html"
nazelo-trust report "$CHAIN" --pubkey "$WS/release.pubkey" --head "$WS/release.head" \
  --json > "$WS/report.json"
python3 - "$WS/report.json" "$VENDOR_IP" <<'PY'
import json, sys
r = json.load(open(sys.argv[1]))
dropped = sorted({d.get("dst") for d in r["enforcement"]["drops"]})
print("report ok:", r["ok"], "| workload:", r["workload"]["status"],
      "| dropped:", dropped)
assert r["ok"] is True, "the honest run's report did not pass"
assert sys.argv[2] in dropped, "fleetlog's usage report was not dropped by the filter"
PY

step "4. the same permit, as cluster egress policies"
python3 -m pimatika_kubernetes "$WS/permit.signed.yaml" -n fleet -l app=obstacle-service \
  > "$WS/cilium-policy.yaml"
python3 -m pimatika_kubernetes "$WS/permit.signed.yaml" -n fleet -l app=obstacle-service \
  --format kubernetes > "$WS/networkpolicy.yaml" 2>/dev/null
echo "wrote cilium-policy.yaml and networkpolicy.yaml"

attack() {
  local name="$1" what="$2" status
  set +e
  run_service "$WS/$name" "ATTACK-$name" > "$WS/$name.out" 2>&1
  status=$?
  set -e
  echo "exit $status, refused before launch: $(grep -o 'workload_identity\.[a-z_]*' "$WS/$name.out" | head -1)"
  if [ "$status" -eq 0 ]; then echo "ATTACK NOT REFUSED: $what" >&2; exit 1; fi
  nazelo-trust report "$WS/chains/$name/chain.jsonl" \
    --pubkey "$WS/release.pubkey" -o "$WS/report-$name.html" 2>/dev/null || true
}

step "5a. a different model under the same signature"
python3 - "$WS/swapped-model/vendor/model.onnx" <<'PY'
import sys
p = sys.argv[1]; b = bytearray(open(p, "rb").read()); b[-5] ^= 0x01
open(p, "wb").write(b)
PY
attack swapped-model "a model the permit does not name ran"

step "5b. the config pointed at another collector"
sed -i "s#$COLLECTOR#http://203.0.113.9:8080#" "$WS/redirected-config/config.json"
attack redirected-config "a config the permit does not name ran"

AFTER="$(wc -l < "$WS/collector.jsonl")"
[ "$AFTER" -eq "$RECEIVED" ] || { echo "the refused runs reached the collector" >&2; exit 1; }

step "done"
echo "release: $RECEIVED batches to the collector, fleetlog's report dropped, chain verified"
echo "attacks: both refused before launch, nothing more reached the collector"
echo "pages:   $WS/report.html, $WS/report-swapped-model.html, $WS/report-redirected-config.html"
