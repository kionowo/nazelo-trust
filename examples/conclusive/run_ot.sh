#!/usr/bin/env bash
# OT (Modbus) in-sandbox conclusive, reproducible. Run as ROOT (netns + eBPF
# bypass lock need CAP_SYS_ADMIN — NOT /dev/kvm). See ot_in_sandbox.py: a blocked
# Modbus function code is dropped by the proxy, an allowed one is relayed.
#   sudo env PATH="/usr/sbin:/usr/bin:/sbin:/bin" ./run_ot.sh
set -euo pipefail
HERE="$(cd "$(dirname "$0")" && pwd)"
PY="${NAZELO_PY:-/usr/local/python/3.12.13/bin/python3}"
exec "$PY" "$HERE/ot_in_sandbox.py"
