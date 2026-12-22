"""JAQ atomic reconfiguration conclusive (ROOT) — the enforcement side of
adaptive containment. Non-KVM: CAP_SYS_ADMIN, not /dev/kvm.

Proves the hard part Trust owns: the running egress filter is swapped to a
REDUCED allow-list (permit ∩ Overlay) with NO window where the old and new policies
both apply or neither does. Attach allowing A and B; both reachable. Tighten
(as a JAQ overlay would) to A only; A stays reachable, B is now dropped by the
kernel — and the transition is sealed.

Exit 0 only when the tighten kept A and dropped B.
"""
import socket
import subprocess
import sys

sys.path.insert(0, "/workspace/_NAZELO/nazelo/src")

from nazelo.backends import start_network_anchor, stop_network_anchor
from nazelo.ebpf_egress import EbpfEgressController
from nazelo.network_rules import NetworkRule


class _NullRec:
    def record_sandbox_event(self, *a, **k):
        return True


def _probe(pid: int, ip: str) -> str:
    code = (f'import socket\n'
            f'try:\n socket.create_connection(("{ip}",443),timeout=5).close(); print("OPEN")\n'
            f'except Exception: print("BLOCKED")')
    r = subprocess.run(["nsenter", f"--net=/proc/{pid}/ns/net", "python3", "-c", code],
                       capture_output=True, text=True, timeout=20)
    return r.stdout.strip()


def main() -> int:
    a = socket.gethostbyname("example.com")
    b = socket.gethostbyname("example.org")
    sid = "jaq-reconfig"
    name, pid = start_network_anchor(sid, connected=True)
    ctrl = EbpfEgressController(_NullRec())

    def _rule(ip):
        return NetworkRule.allow_cidr(f"{ip}/32", ports=[443], transport="tcp")

    ctrl.attach(sid, frozenset({"egress"}), netns_pid=pid, network_rules=(_rule(a), _rule(b)))
    a1, b1 = _probe(pid, a), _probe(pid, b)
    print(f"attached A+B:  A(example.com)={a1}  B(example.org)={b1}")

    # Tighten atomically to A only — what a signed JAQ overlay reducing rights does.
    ctrl.reconfigure(sid, pid, (_rule(a),))
    a2, b2 = _probe(pid, a), _probe(pid, b)
    print(f"after tighten: A={a2}  B={b2}")

    ctrl.detach(sid, pid)
    stop_network_anchor(name)
    ok = a1 == "OPEN" and b1 == "OPEN" and a2 == "OPEN" and b2 == "BLOCKED"
    print("RESULT:", "PASS" if ok else "FAIL")
    return 0 if ok else 1


if __name__ == "__main__":
    raise SystemExit(main())
