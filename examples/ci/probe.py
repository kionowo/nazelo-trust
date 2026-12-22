"""Deterministic probe: connect to an allowed local server and a denied IP.
argv[1]=allowed host, argv[2]=allowed port.

The denied target is 192.0.2.123 (TEST-NET-1, RFC 5737 — reserved for docs, not
routable). It is deliberately NON-symmetric: reversing its bytes gives
123.2.0.192, so an endianness regression in the drop-evidence decode shows up
immediately (unlike 1.1.1.1, which is byte-symmetric). It is never in the permit,
so the eBPF filter drops it locally regardless of routability.
"""
import socket, sys

DENIED = "192.0.2.123"

def probe(host, port, t=4):
    try:
        s = socket.create_connection((host, int(port)), timeout=t); s.close(); return "OPEN"
    except Exception as e:  # noqa: BLE001
        return "BLOCKED(%s)" % type(e).__name__
print("allowed local %s:%s ->" % (sys.argv[1], sys.argv[2]), probe(sys.argv[1], sys.argv[2]))
print("denied  %s:443 ->" % DENIED, probe(DENIED, 443))
