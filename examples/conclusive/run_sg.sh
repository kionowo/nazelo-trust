#!/usr/bin/env bash
# Service-graph egress narrowing, reproducible, at the KERNEL. Run as ROOT (a
# per-run network namespace + eBPF attach need CAP_SYS_ADMIN — NOT /dev/kvm).
#
# Proves the graph narrows egress at the kernel, not just in projection: BOTH
# targets are contract-permitted, but the signed service_graph names only
# `web -> api` (example.com). The other target (example.org) is contract-
# permitted yet NOT an out-edge of this service, so the eBPF filter DROPS it.
#
#   sudo env PATH="/path/to/litatoli/dir:$PATH" ./run_sg.sh
#
# Nothing to set up: the permit it runs is signed with the keys committed in
# examples/conclusive/keys, and the script uses them. Pass LITATOLI_KEY_FILE
# and LITATOLI_ED25519_KEY_FILE to use your own — and re-sign the permit with
# them (`pimatika-cli sign-permit`), or it will not verify.
set -euo pipefail

HERE="$(cd "$(dirname "$0")" && pwd)"
REPO="$(cd "$HERE/../.." && pwd)"
source "$HERE/../_guard.sh"
use_example_keys "$REPO"
WS="${NAZELO_TRUST_WS:-$HERE/.run_sg}"
# Beside the workspace, never in it: a chain the workload can write is refused.
CHAIN="${WS%/}.evidence/chain.jsonl"
RECEIPT="${HEAD_RECEIPT:-${WS%/}.head}"
RUN_ID="${RUN_ID:-RUN-SG-KERNEL}"

validate_ws "$WS" "$REPO"
rm -rf "$WS" "${WS%/}.evidence"; mkdir -p "$WS"
cp "$HERE/permit.servicegraph-kernel.signed.yaml" "$HERE/probe_sg.py" "$WS/"
ON_IP="$(python3 -c 'import socket; print(socket.gethostbyname("example.com"))')"
OFF_IP="$(python3 -c 'import socket; print(socket.gethostbyname("example.org"))')"
echo "on-graph example.com=$ON_IP  off-graph example.org=$OFF_IP"

cd "$WS"
NAZELO_EBPF_COMPILE_TIMEOUT_S="${NAZELO_EBPF_COMPILE_TIMEOUT_S:-120}" \
  nazelo-trust run \
    --evidence-log "$CHAIN" \
    --permit permit.servicegraph-kernel.signed.yaml \
    --code probe_sg.py \
    --run-id "$RUN_ID" \
    -- python3 probe_sg.py "$ON_IP" "$OFF_IP"

echo
echo "=== verify the unified chain (PimaTika narrowing + naZelo lifecycle) ==="
PUB="$(litatoli export-pubkey)"
record_head_receipt "$CHAIN" "$RECEIPT"
verify_chain_strict "$CHAIN" "$PUB" "$RECEIPT" "$WS/verify.json"
echo "chain: $CHAIN"
