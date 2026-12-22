"""OT in-sandbox conclusive (ROOT) — the stream proxy policing industrial
protocols behind the eBPF bypass lock. Non-KVM: CAP_SYS_ADMIN, not /dev/kvm.

Proves the OT enforcement the proxy engine has (`enforce_modbus/_s7/_mqtt`) holds
in a real sandbox, for EACH protocol: a PDU carrying a blocked operation (a
Modbus/S7 function code, an MQTT publish topic) is dropped by the proxy before it
reaches the PLC; an allowed PDU is relayed to the (ghost) PLC. The workload's only
egress path is the proxy (bypass lock), so it cannot reach the PLC directly.

Exit 0 only when all three protocols hold.
"""
import asyncio
import ipaddress
import socket
import struct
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


# --- protocol PDUs -----------------------------------------------------------
def _modbus_pdu(fc: int) -> bytes:
    body = struct.pack(">BBH", 0x01, fc, 0x0000)
    return struct.pack(">HHH", 0x0001, 0x0000, len(body)) + body


def _s7_pdu(fc: int) -> bytes:
    cotp = b"\x02\xf0\x80"
    s7 = b"\x32\x01\x00\x00\x00\x00\x00\x02\x00\x00"  # 10-byte header, param_len=2
    param = bytes([fc]) + b"\x00"                       # function byte at offset 17
    payload = cotp + s7 + param
    return b"\x03\x00" + struct.pack(">H", 4 + len(payload)) + payload


def _mqtt_publish(topic: str) -> bytes:
    tb = topic.encode()
    var = struct.pack(">H", len(tb)) + tb              # topic len + topic (QoS 0)
    return bytes([0x30, len(var)]) + var               # 0x30 = PUBLISH


PROTOCOLS = [
    ("modbus", dict(blocked_function_codes=(6,)),
     _modbus_pdu(3), _modbus_pdu(6), "fc=3", "fc=6"),
    ("s7", dict(blocked_function_codes=(0x1d,)),
     _s7_pdu(0x04), _s7_pdu(0x1d), "fc=4", "fc=29"),
    ("mqtt", dict(blocked_topics=("factory/secret",)),
     _mqtt_publish("factory/telemetry"), _mqtt_publish("factory/secret"),
     "factory/telemetry", "factory/secret"),
]


def _in_netns(pid: int, pycode: str):
    return subprocess.run(
        ["nsenter", f"--net=/proc/{pid}/ns/net", "python3", "-c", pycode],
        capture_output=True, text=True, timeout=30)


def _send_probe(proxy_ip: str, pdu: bytes) -> str:
    return f"""
import socket
try:
    s = socket.create_connection(("{proxy_ip}", 502), timeout=6)
    s.sendall({pdu!r})
    data = s.recv(16); s.close()
    print("RELAYED" if data else "DROPPED")
except Exception as e:
    print("BLOCKED", type(e).__name__)
"""


def _start_ghost_plc():
    loop = asyncio.new_event_loop()
    ready = threading.Event()
    addr = {}

    async def _plc(reader, writer):
        try:
            await reader.read(64)
            writer.write(b"\x00\x01\x00\x00\x00\x05\x01\x03\x02\x00\x00")
            await writer.drain()
        finally:
            writer.close()

    def _run():
        asyncio.set_event_loop(loop)
        srv = loop.run_until_complete(asyncio.start_server(_plc, "127.0.0.1", 0))
        addr["hp"] = srv.sockets[0].getsockname()
        ready.set()
        loop.run_forever()

    threading.Thread(target=_run, daemon=True).start()
    ready.wait(5)
    return loop, addr["hp"][0], addr["hp"][1]


def _run_protocol(proto, policy_kw, allowed_pdu, blocked_pdu,
                  allowed_label, blocked_label) -> bool:
    plc_loop, plc_host, plc_port = _start_ghost_plc()
    sid = f"ot-{proto}"
    anchor_name, pid = start_network_anchor(sid, connected=True)
    host_ip = _host_ip_of(anchor_name)
    mgr = L7ProxyManager(
        policy_map={plc_host: HostPolicy(host=plc_host, protocol=proto, **policy_kw)},
        recorder=_NullRec(), dest_target=(plc_host, plc_port))
    loop = asyncio.new_event_loop()
    ready = threading.Event()

    def run_proxy():
        asyncio.set_event_loop(loop)
        loop.run_until_complete(mgr.start(host_ip, 502))
        ready.set()
        loop.run_forever()

    threading.Thread(target=run_proxy, daemon=True).start()
    ready.wait(5)
    ctrl = EbpfEgressController(_NullRec())
    ctrl.attach(sid, frozenset({"egress"}), netns_pid=pid,
                network_rules=tuple(proxy_egress_rules(host_ip, 502)))
    try:
        a = _in_netns(pid, _send_probe(host_ip, allowed_pdu)).stdout.strip()
        b = _in_netns(pid, _send_probe(host_ip, blocked_pdu)).stdout.strip()
    finally:
        ctrl.detach(sid, pid)
        asyncio.run_coroutine_threadsafe(mgr.stop(), loop).result(5)
        loop.call_soon_threadsafe(loop.stop)
        plc_loop.call_soon_threadsafe(plc_loop.stop)
        stop_network_anchor(anchor_name)
    sealed = {d.get("method"): d["action"] for d in mgr.decisions}
    ok = (a == "RELAYED" and b in ("DROPPED", "BLOCKED")
          and sealed.get(blocked_label) == "block")
    print(f"  {proto:6} allowed({allowed_label})={a:8} blocked({blocked_label})={b:8} "
          f"sealed={sealed}  -> {'PASS' if ok else 'FAIL'}")
    return ok


def main() -> int:
    print("OT in-sandbox — proxy policing Modbus / S7 / MQTT behind the bypass lock")
    ok = True
    for proto, kw, allowed, blocked, al, bl in PROTOCOLS:
        ok &= _run_protocol(proto, kw, allowed, blocked, al, bl)
    print("RESULT:", "PASS" if ok else "FAIL")
    return 0 if ok else 1


if __name__ == "__main__":
    raise SystemExit(main())
