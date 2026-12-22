"""L7 in-sandbox conclusive test (ROOT) — proxy + eBPF bypass-lock in a real
network namespace. Non-KVM: needs CAP_SYS_ADMIN (netns + eBPF), not /dev/kvm.

Proves the three things the L7 stack could not validate without a privileged
host:

1. **Bypass lock** — the eBPF allow-list is the proxy address ALONE, so the
   workload's only egress path is the proxy. A direct connection to the real
   target IP is dropped by the kernel.
2. **L7 enforcement** — the proxy admits a host the policy allows and DROPS a
   host it does not (deny-all default), reading the destination from the TLS
   SNI without terminating.
3. **Sealing** — every decision is sealed so the attestation can lift them.

Exit 0 only when all three hold; prints a line per check.
"""
import asyncio
import ipaddress
import socket
import subprocess
import sys
import threading

sys.path.insert(0, "/workspace/_NAZELO/nazelo/src")

from nazelo.backends import _LOCAL_ANCHORS, start_network_anchor, stop_network_anchor
from nazelo.ebpf_egress import EbpfEgressController
from nazelo.l7_integration import L7ProxyManager, proxy_egress_rules
from nazelo.l7_proxy import HostPolicy


class _NullRec:
    def record_sandbox_event(self, *a, **k):
        return True


def _host_ip_of(anchor_name: str) -> str:
    sub = _LOCAL_ANCHORS[anchor_name].subnet
    return str(list(ipaddress.ip_network(sub).hosts())[0])


def _in_netns(pid: int, pycode: str):
    return subprocess.run(
        ["nsenter", f"--net=/proc/{pid}/ns/net", "python3", "-c", pycode],
        capture_output=True, text=True, timeout=30)


def _tls_probe(dst_ip: str, sni: str) -> str:
    return f"""
import socket, ssl
try:
    raw = socket.create_connection(("{dst_ip}", 443), timeout=6)
    ss = ssl.create_default_context().wrap_socket(raw, server_hostname="{sni}")
    ss.sendall(b"GET / HTTP/1.1\\r\\nHost: {sni}\\r\\nConnection: close\\r\\n\\r\\n")
    head = ss.recv(20); ss.close()
    print("OPEN", head[:15])
except Exception as e:
    print("BLOCKED", type(e).__name__)
"""


def main() -> int:
    real_ip = socket.gethostbyname("example.com")
    sid = "l7-conclusive"
    anchor_name, pid = start_network_anchor(sid, connected=True)
    host_ip = _host_ip_of(anchor_name)
    print(f"netns pid={pid}  proxy={host_ip}:443  real example.com={real_ip}")

    mgr = L7ProxyManager(policy_map={
        "example.com": HostPolicy(host="example.com",
                                  allowed_methods=("GET",), protocol="tls"),
    }, recorder=_NullRec())
    loop = asyncio.new_event_loop()
    ready = threading.Event()

    def run_proxy():
        asyncio.set_event_loop(loop)
        loop.run_until_complete(mgr.start(host_ip, 443))
        ready.set()
        loop.run_forever()

    threading.Thread(target=run_proxy, daemon=True).start()
    ready.wait(5)

    ctrl = EbpfEgressController(_NullRec())
    ctrl.attach(sid, frozenset({"egress"}), netns_pid=pid,
                network_rules=tuple(proxy_egress_rules(host_ip, 443)))

    ok = True
    try:
        # 1) allowed host, THROUGH the proxy -> reaches example.com
        r = _in_netns(pid, _tls_probe(host_ip, "example.com"))
        via = r.stdout.strip()
        print("via-proxy  (example.com, allowed):", via or r.stderr.strip()[:120])
        ok &= via.startswith("OPEN")

        # 2) bypass attempt: DIRECT to the real IP -> eBPF drops it
        r = _in_netns(pid, _tls_probe(real_ip, "example.com"))
        direct = r.stdout.strip()
        print("direct     (bypass attempt):     ", direct)
        ok &= direct.startswith("BLOCKED")

        # 3) L7 deny: reach the proxy but ask for a host the policy forbids
        r = _in_netns(pid, _tls_probe(host_ip, "example.org"))
        denied = r.stdout.strip()
        print("via-proxy  (example.org, denied):", denied)
        ok &= denied.startswith("BLOCKED")
    finally:
        ctrl.detach(sid, pid)
        asyncio.run_coroutine_threadsafe(mgr.stop(), loop).result(5)
        loop.call_soon_threadsafe(loop.stop)
        stop_network_anchor(anchor_name)

    print("sealed L7 decisions:")
    seen = {}
    for d in mgr.decisions:
        seen[d["host"]] = d["action"]
        print(f"   {d['host']:15s} -> {d['action']:6s} | {d['reason'][:56]}")
    ok &= seen.get("example.com") == "allow" and seen.get("example.org") == "block"

    print("RESULT:", "PASS" if ok else "FAIL")
    return 0 if ok else 1


if __name__ == "__main__":
    raise SystemExit(main())
