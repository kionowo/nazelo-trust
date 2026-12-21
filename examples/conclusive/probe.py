"""Egress probe run inside the sandbox: connect to an allowed IP and a denied one.

argv[1] is the allowed IP (example.com, resolved host-side and passed in because
DNS inside the sandbox is itself denied). 1.1.1.1 is never allowed by the permit.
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

allowed_ip = sys.argv[1]
print("allowed  example.com %s:443 ->" % allowed_ip, probe(allowed_ip))
print("denied   1.1.1.1:443          ->", probe("1.1.1.1"))
