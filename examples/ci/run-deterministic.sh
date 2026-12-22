#!/usr/bin/env bash
# Deterministic three-brick E2E for CI. No internet, no DNS:
#   ALLOW = a local HTTP server (reachable from the sandbox via the veth gateway)
#   DENY  = 192.0.2.123 (TEST-NET-1, non-symmetric — exposes endianness bugs in
#           the drop-evidence decode; dropped by the eBPF filter locally)
# The permit is signed at test time against the local server's address, so it is
# reproducible on any host regardless of its IP.
#
# Run as ROOT (per-run netns needs CAP_SYS_ADMIN). Requires the litatoli binary
# + keys, the pimatika-cli binary (to sign the permit), and the eBPF tooling.
#
#   sudo env LITATOLI_KEY_FILE=~/.config/litatoli/signing.key \
#            LITATOLI_ED25519_KEY_FILE=~/.config/litatoli/ed25519.key \
#            PATH="/path/to/litatoli/dir:$PATH" \
#            PIMATIKA_CLI=/path/to/pimatika-cli \
#            ./run-deterministic.sh
set -euo pipefail

HERE="$(cd "$(dirname "$0")" && pwd)"
REPO="$(cd "$HERE/../.." && pwd)"
source "$HERE/../_guard.sh"
use_example_keys "$REPO"
WS="${NAZELO_TRUST_WS:-$HERE/.run}"
# Beside the workspace, never in it: a chain the workload can write is refused.
CHAIN="${WS%/}.evidence/chain.jsonl"
RECEIPT="${HEAD_RECEIPT:-${WS%/}.head}"
RUN_ID="${RUN_ID:-CI-DETERMINISTIC}"
PIMATIKA_CLI="${PIMATIKA_CLI:-pimatika-cli}"

# An explicitly routable local address — the IP the host uses to reach the
# outside, which the sandbox's netns reaches back through the veth gateway. NOT
# gethostbyname(gethostname()), which can return 127.0.1.1 or hit DNS/NSS.
HOST_IP="$(python3 -c 'import socket; s=socket.socket(socket.AF_INET,socket.SOCK_DGRAM); s.connect(("1.1.1.1",1)); print(s.getsockname()[0]); s.close()')"

validate_ws "$WS" "$REPO"
rm -rf "$WS" "${WS%/}.evidence"; mkdir -p "$WS"
cp "$HERE/probe.py" "$HERE/server.py" "$WS/"

# A local HTTP server on a kernel-chosen free port (no fixed-port collision).
python3 "$WS/server.py" "$WS/port" >/dev/null 2>&1 &
SRV=$!
trap 'kill "$SRV" 2>/dev/null || true' EXIT
for _ in $(seq 1 50); do [ -s "$WS/port" ] && break; sleep 0.1; done
PORT="$(cat "$WS/port")"
echo "local server target: http://$HOST_IP:$PORT  (denied: 192.0.2.123)"

# Sign a permit allowing exactly the local server, about exactly this probe:
# the run compares probe.py with code_digest before it starts.
CODE_DIGEST="$("$PIMATIKA_CLI" digest-path "$WS/probe.py")"
sed -e "s#__TARGET__#http://$HOST_IP:$PORT#" -e "s#__CODE_DIGEST__#$CODE_DIGEST#" \
  "$HERE/permit.template.yaml" > "$WS/permit.draft.yaml"
"$PIMATIKA_CLI" sign-permit --permit "$WS/permit.draft.yaml" --out "$WS/permit.signed.yaml"

cd "$WS"
NAZELO_EBPF_COMPILE_TIMEOUT_S="${NAZELO_EBPF_COMPILE_TIMEOUT_S:-120}" \
  nazelo-trust run \
    --evidence-log "$CHAIN" \
    --permit permit.signed.yaml \
    --code probe.py \
    --probe https://192.0.2.123 \
    --run-id "$RUN_ID" \
    -- python3 probe.py "$HOST_IP" "$PORT"

echo
echo "=== verify (pinned signer + durable head receipt, strict) ==="
PUB="$(litatoli export-pubkey)"
record_head_receipt "$CHAIN" "$RECEIPT"
verify_chain_strict "$CHAIN" "$PUB" "$RECEIPT" "$WS/verify.json"
echo "run_id=$RUN_ID  chain=$CHAIN"
