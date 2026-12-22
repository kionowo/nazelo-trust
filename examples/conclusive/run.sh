#!/usr/bin/env bash
# The three-brick conclusive test, reproducible. Run as ROOT (a per-run network
# namespace needs CAP_SYS_ADMIN). Requires: the litatoli binary, the
# eBPF tooling (bpftool/tc/clang/nsenter), a workspace under a real filesystem.
#
#   sudo env PATH="/path/to/litatoli/dir:$PATH" ./run.sh
#
# Nothing to set up: the permit it runs is signed with the keys committed in
# examples/conclusive/keys, and the script uses them. Pass LITATOLI_KEY_FILE
# and LITATOLI_ED25519_KEY_FILE to use your own — and re-sign the permit with
# them (`pimatika-cli sign-permit`), or it will not verify.
#
# Pass --publish to copy the result into the committed sample (and into the
# website beside this repo), instead of leaving it in the gitignored .run/.
set -euo pipefail

HERE="$(cd "$(dirname "$0")" && pwd)"
REPO="$(cd "$HERE/../.." && pwd)"
source "$HERE/../_guard.sh"
use_example_keys "$REPO"
WS="${NAZELO_TRUST_WS:-$HERE/.run}"          # workspace (must be a real fs, not tmpfs)
# Beside the workspace, never in it: a chain the workload can write is refused.
CHAIN="${WS%/}.evidence/chain.jsonl"
RECEIPT="${HEAD_RECEIPT:-${WS%/}.head}"   # durable head receipt, OUTSIDE the chain dir
RUN_ID="${RUN_ID:-RUN-CONCLUSIVE}"

validate_ws "$WS" "$REPO"
rm -rf "$WS" "${WS%/}.evidence"; mkdir -p "$WS"
cp "$HERE/permit.signed.yaml" "$HERE/probe.py" "$WS/"
ALLOWED_IP="$(python3 -c 'import socket; print(socket.gethostbyname("example.com"))')"
echo "example.com resolved host-side to $ALLOWED_IP"

cd "$WS"
NAZELO_EBPF_COMPILE_TIMEOUT_S="${NAZELO_EBPF_COMPILE_TIMEOUT_S:-120}" \
  nazelo-trust run \
    --evidence-log "$CHAIN" \
    --permit permit.signed.yaml \
    --code probe.py \
    --probe https://1.1.1.1 \
    --run-id "$RUN_ID" \
    -- python3 probe.py "$ALLOWED_IP"

echo
echo "=== verify the unified chain (PimaTika decisions + naZelo lifecycle) ==="
PUB="$(litatoli export-pubkey)"
record_head_receipt "$CHAIN" "$RECEIPT"
verify_chain_strict "$CHAIN" "$PUB" "$RECEIPT" "$WS/verify.json"
echo "chain: $CHAIN"

# --publish: copy the run out of the gitignored workspace and into the two
# places that SHOW it — this repo's committed sample, and the website that
# serves it for download. Without this the run leaves nothing behind: $WS is
# .run/, which is gitignored, and on 2026-08-18 a re-recorded chain was
# announced in a commit message while existing on no disk at all.
#
# The three files travel together on purpose. A chain without its head verifies
# only that it agrees with itself; without the pubkey there is nothing to check
# the signatures against.
if [[ "${1:-}" == "--publish" ]]; then
  SITE="${NAZELO_SITE_DIR:-$REPO/../nazelo-website}"
  install -m 644 "$CHAIN"    "$HERE/sample-chain.jsonl"
  install -m 644 "$RECEIPT"  "$HERE/sample-chain.head"
  install -m 644 "$WS/verify.json" "$HERE/sample-verify.json"
  echo "$PUB" > "$HERE/sample-chain.pubkey"
  echo "published to $HERE/sample-chain.*"
  # The site SERVES these from public/, which is what the page links. Writing
  # them to the repository root instead put them where nothing serves them, and
  # the site then went on publishing the previous run with nothing to say so.
  if [[ -d "$SITE/public" ]]; then
    install -m 644 "$CHAIN"   "$SITE/public/sample-chain.jsonl"
    install -m 644 "$RECEIPT" "$SITE/public/sample-chain.head"
    echo "$PUB" > "$SITE/public/sample-chain.pubkey"
    echo "published to $SITE/public/sample-chain.*"
    echo "now: cd $SITE && python3 build.py && python3 check-claims.py" >&2
    echo "  check-claims compares the page's packet counts with THIS chain, so" >&2
    echo "  a count that moved is a sentence to rewrite, in both languages." >&2
  elif [[ -d "$SITE" ]]; then
    echo "note: $SITE has no public/ — not the site layout this expects" >&2
  else
    echo "note: no site at $SITE; set NAZELO_SITE_DIR to publish there too" >&2
  fi
fi
