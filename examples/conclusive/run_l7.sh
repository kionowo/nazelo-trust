#!/usr/bin/env bash
# L7 in-sandbox conclusive test, reproducible. Run as ROOT (a per-run network
# namespace + eBPF bypass-lock need CAP_SYS_ADMIN — NOT /dev/kvm).
#
# Proves the proxy + eBPF bypass-lock end-to-end in a real netns: the workload
# reaches an allowed host ONLY through the proxy, a direct connection to the
# real IP is dropped by the kernel, and a host the policy forbids is dropped by
# the proxy. See l7_in_sandbox.py for the checks; it exits non-zero on any miss.
#
#   sudo env PATH="/usr/sbin:/usr/bin:/sbin:/bin" ./run_l7.sh
set -euo pipefail

HERE="$(cd "$(dirname "$0")" && pwd)"
PY="${NAZELO_PY:-/usr/local/python/3.12.13/bin/python3}"
exec "$PY" "$HERE/l7_in_sandbox.py"
