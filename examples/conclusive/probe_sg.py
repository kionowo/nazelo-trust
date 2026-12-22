"""Service-graph egress probe, run inside the sandbox.

Both targets are permitted by a usage_contract, so a contract-only policy would
let BOTH through. The signed service_graph names only ``web -> api`` (the first
target), so the second — contract-permitted but NOT an out-edge of this service
— must be narrowed away and DROPPED by the eBPF filter, not merely un-projected.

argv[1] = on-graph IP (expect OPEN); argv[2] = off-graph IP (expect BLOCKED).
IPs are resolved host-side and passed in because DNS inside the sandbox is denied.
"""
import socket
import sys


def probe(ip, port=443, t=4):
    try:
        s = socket.create_connection((ip, port), timeout=t)
        s.close()
        return "OPEN"
    except Exception as e:  # noqa: BLE001
        return "BLOCKED(%s)" % type(e).__name__


on_graph, off_graph = sys.argv[1], sys.argv[2]
print("on-graph  (web->api)      %s:443 ->" % on_graph, probe(on_graph))
print("off-graph (contract only) %s:443 ->" % off_graph, probe(off_graph))
