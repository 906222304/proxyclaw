"""Live rule-policy test: real WinDivert, real proxyclaw.exe, real TCP.

Starts proxyclaw.exe (administrator required) with a throwaway config whose
default group points at a SOCKS5 server run by this script. Each case runs a
private copy of System32 curl.exe under a unique name, so exactly one rule
matches it, and checks whether the connection went through the SOCKS5 server
(proxied) or not (direct). Both paths must still complete the request.

UDP cases send DNS queries from one socket to two resolvers (1.1.1.1 and
8.8.8.8) through the SOCKS5 server's UDP ASSOCIATE relay and check each reply
comes back from the resolver it was sent to (per-packet addressing).

Destinations are public anycast addresses (1.1.1.1 / 1.0.0.1 / 8.8.8.8), so
the runner needs outbound internet. No other proxy or service is needed.

Usage (elevated):
    python tests/e2e_rule_policy.py --exe build/Release/proxyclaw.exe
"""
from __future__ import annotations

import argparse
import ctypes
import json
import os
import pathlib
import secrets
import select
import shutil
import socket
import struct
import subprocess
import sys
import tempfile
import threading
import time
import urllib.request

API = "http://127.0.0.1:18080/api"
SYSTEM_CURL = pathlib.Path(os.environ.get("SystemRoot", r"C:\Windows")) / "System32" / "curl.exe"


UDP_ECHO_PORT = 5354


class Socks5Server:
    """Minimal SOCKS5 CONNECT relay that records every requested destination."""

    def __init__(
        self,
        auth: tuple[str, str] | None = None,
        refuse_udp: bool = False,
        dns_overrides: dict[str, str] | None = None,
        http_mocks: dict[tuple[str, int], bytes] | None = None,
    ) -> None:
        self.lock = threading.Lock()
        self.seen: list[tuple[str, int]] = []
        self.seen_udp: list[tuple[str, int]] = []
        self.seen_dns_qnames: list[tuple[str, int]] = []
        self.auth = auth
        self.refuse_udp = refuse_udp
        self.dns_overrides = {k.lower().rstrip("."): v for k, v in (dns_overrides or {}).items()}
        self.http_mocks = dict(http_mocks or {})
        # When set, IPv6 (ATYP 4) CONNECTs are refused with this REP: a proxy
        # without IPv6 egress (ipv6.mode = proxy fallback, ipv6_egress.hpp).
        self.v6_rep: int | None = None
        self.listener = socket.socket()
        self.listener.bind(("127.0.0.1", 0))
        self.listener.listen(64)
        self.port = self.listener.getsockname()[1]
        threading.Thread(target=self._accept, daemon=True).start()

    def take(self) -> list[tuple[str, int]]:
        with self.lock:
            out, self.seen = self.seen, []
        return out

    def take_dns_qnames(self) -> list[tuple[str, int]]:
        with self.lock:
            out, self.seen_dns_qnames = self.seen_dns_qnames, []
        return out

    @staticmethod
    def _parse_dns_question(pkt: bytes) -> tuple[str, int, int] | None:
        if len(pkt) < 17 or (pkt[2] & 0x80) != 0:
            return None
        pos = 12
        labels: list[str] = []
        while pos < len(pkt):
            ln = pkt[pos]
            pos += 1
            if ln == 0:
                break
            if (ln & 0xC0) != 0 or pos + ln > len(pkt):
                return None
            labels.append(pkt[pos:pos + ln].decode("ascii", errors="replace"))
            pos += ln
        if pos + 4 > len(pkt):
            return None
        qtype = struct.unpack("!H", pkt[pos:pos + 2])[0]
        return ".".join(labels).lower(), qtype, pos + 4

    @staticmethod
    def _build_dns_reply(query: bytes, qend: int, qtype: int, ip4: str) -> bytes:
        hdr_id = query[:2]
        question = query[12:qend]
        if qtype == 1:
            hdr = hdr_id + b"\x81\x80\x00\x01\x00\x01\x00\x00\x00\x00"
            ans = b"\xc0\x0c\x00\x01\x00\x01\x00\x00\x00\x3c\x00\x04" + socket.inet_aton(ip4)
            return hdr + question + ans
        hdr = hdr_id + b"\x81\x80\x00\x01\x00\x00\x00\x00\x00\x00"
        return hdr + question

    def _accept(self) -> None:
        while True:
            try:
                conn, _ = self.listener.accept()
            except OSError:
                return
            threading.Thread(target=self._serve, args=(conn,), daemon=True).start()

    @staticmethod
    def _exact(sock: socket.socket, n: int) -> bytes:
        data = b""
        while len(data) < n:
            part = sock.recv(n - len(data))
            if not part:
                raise EOFError
            data += part
        return data

    def _serve(self, conn: socket.socket) -> None:
        conn.settimeout(15)
        try:
            ver, nmethods = self._exact(conn, 2)
            methods = self._exact(conn, nmethods)
            if self.auth is not None:
                if 2 not in methods:
                    conn.sendall(b"\x05\xff")
                    return
                conn.sendall(b"\x05\x02")
                aver, ulen = self._exact(conn, 2)
                user = self._exact(conn, ulen).decode("utf-8", errors="replace")
                plen = self._exact(conn, 1)[0]
                pw = self._exact(conn, plen).decode("utf-8", errors="replace")
                if aver != 1 or (user, pw) != self.auth:
                    conn.sendall(b"\x01\x01")
                    return
                conn.sendall(b"\x01\x00")
            else:
                conn.sendall(b"\x05\x00")
            ver, cmd, _, atyp = self._exact(conn, 4)
            if atyp == 1:
                host = socket.inet_ntoa(self._exact(conn, 4))
            elif atyp == 3:
                host = self._exact(conn, self._exact(conn, 1)[0]).decode()
            elif atyp == 4:
                host = socket.inet_ntop(socket.AF_INET6, self._exact(conn, 16))
            else:
                return
            port = struct.unpack("!H", self._exact(conn, 2))[0]
            with self.lock:
                self.seen.append((host, port))
            if cmd == 3:
                if self.refuse_udp:
                    conn.sendall(b"\x05\x07\x00\x01" + b"\x00" * 6)
                    return
                self._udp_associate(conn)
                return
            if cmd != 1:
                conn.sendall(b"\x05\x07\x00\x01" + b"\x00" * 6)
                return
            if atyp == 4 and self.v6_rep is not None:
                conn.sendall(bytes([5, self.v6_rep, 0, 1]) + b"\x00" * 6)
                return
            if (host, port) in self.http_mocks:
                conn.sendall(b"\x05\x00\x00\x01" + socket.inet_aton("0.0.0.0") + b"\x00\x00")
                conn.recv(4096)
                conn.sendall(self.http_mocks[(host, port)])
                return
            if host == V6_PROBE_TARGET:
                # /test-ipv6 probe target: answer as an HTTP server would.
                conn.sendall(b"\x05\x00\x00\x01" + socket.inet_aton("0.0.0.0") + b"\x00\x00")
                conn.recv(1024)
                conn.sendall(b"HTTP/1.1 301 Moved Permanently\r\nContent-Length: 0\r\n\r\n")
                return
            if host == V6_TARGET:
                # ipv6.mode = proxy case: the runner has no IPv6 route, so
                # the recorder plays the server (ATYP 4 reached it).
                conn.sendall(b"\x05\x00\x00\x01" + socket.inet_aton("0.0.0.0") + b"\x00\x00")
                req = conn.recv(64)
                conn.sendall(b"pc-v6-ok " + req)
                return
            upstream = socket.create_connection((host, port), timeout=10)
            conn.sendall(b"\x05\x00\x00\x01" + socket.inet_aton("0.0.0.0") + b"\x00\x00")
            self._pump(conn, upstream)
        except Exception:
            pass
        finally:
            conn.close()

    def _udp_associate(self, conn: socket.socket) -> None:
        """RFC 1928 UDP ASSOCIATE: relay datagrams while the TCP control lives.

        `relay` faces proxyclaw on loopback; `out` faces the internet (a
        loopback-bound socket cannot send to a public address)."""
        relay = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        relay.bind(("127.0.0.1", 0))
        out = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        out.bind(("0.0.0.0", 0))
        bnd_port = relay.getsockname()[1]
        conn.sendall(b"\x05\x00\x00\x01" + socket.inet_aton("127.0.0.1") + struct.pack("!H", bnd_port))
        client = None
        try:
            while True:
                readable, _, _ = select.select([conn, relay, out], [], [], 0.5)
                for sock in readable:
                    try:
                        if sock is conn:
                            if conn.recv(1) == b"":
                                return  # control closed
                        elif sock is relay:
                            data, src = relay.recvfrom(65535)
                            if len(data) < 10 or data[:3] != b"\x00\x00\x00" or data[3] not in (1, 4):
                                continue
                            client = src
                            if data[3] == 4:
                                # ipv6.mode = proxy: no IPv6 route on the
                                # runner, so the recorder answers for the
                                # target with an ATYP 4 header.
                                if len(data) < 22:
                                    continue
                                host = socket.inet_ntop(socket.AF_INET6, data[4:20])
                                port = struct.unpack("!H", data[20:22])[0]
                                with self.lock:
                                    self.seen_udp.append((host, port))
                                if host == V6_TARGET:
                                    relay.sendto(data[:22] + b"pc-v6u-ok " + data[22:], client)
                                continue
                            host = socket.inet_ntoa(data[4:8])
                            port = struct.unpack("!H", data[8:10])[0]
                            with self.lock:
                                self.seen_udp.append((host, port))
                            if port == UDP_ECHO_PORT:
                                # Synthetic non-53 multi-peer UDP echo responder so
                                # generic UDP relay tests stay decoupled from port-53
                                # DNS rewriting and caching.
                                relay.sendto(data[:10] + b"pc-echo:" + data[10:], client)
                                continue
                            if port == 53:
                                parsed = self._parse_dns_question(data[10:])
                                if parsed is not None:
                                    qname, qtype, qend = parsed
                                    with self.lock:
                                        self.seen_dns_qnames.append((qname, qtype))
                                    if qname in self.dns_overrides:
                                        resp = self._build_dns_reply(
                                            data[10:], qend, qtype, self.dns_overrides[qname]
                                        )
                                        relay.sendto(data[:10] + resp, client)
                                        continue
                            out.sendto(data[10:], (host, port))
                        else:
                            data, src = out.recvfrom(65535)
                            if client is not None:
                                header = b"\x00\x00\x00\x01" + socket.inet_aton(src[0]) + struct.pack("!H", src[1])
                                relay.sendto(header + data, client)
                    except ConnectionResetError:
                        continue  # ICMP unreachable reported on a UDP socket
        except OSError as e:
            print(f"socks5 udp associate ended: {e!r}", file=sys.stderr)
        finally:
            relay.close()
            out.close()

    def take_udp(self) -> list[tuple[str, int]]:
        with self.lock:
            out, self.seen_udp = self.seen_udp, []
        return out

    @staticmethod
    def _pump(a: socket.socket, b: socket.socket) -> None:
        def one_way(src: socket.socket, dst: socket.socket) -> None:
            try:
                while True:
                    data = src.recv(65536)
                    if not data:
                        break
                    dst.sendall(data)
            except OSError:
                pass
            finally:
                try:
                    dst.shutdown(socket.SHUT_WR)
                except OSError:
                    pass

        t = threading.Thread(target=one_way, args=(b, a), daemon=True)
        t.start()
        one_way(a, b)
        t.join(20)
        b.close()


def rule(name: str, protocol: str = "tcp", **dst) -> dict:
    return {
        "id": f"e2e_{name}",
        "name": f"e2e {name}",
        "enabled": True,
        "process_name": f"pc_e2e_{name}.exe",
        "cmdline_pattern": "",
        "image_path_pattern": "",
        "hack_tree": True,
        "protocol": protocol,
        "proxy_group_id": 0,
        "dst_filter": {
            "include_cidrs": dst.get("include_cidrs", []),
            "exclude_cidrs": dst.get("exclude_cidrs", []),
            "include_ports": dst.get("include_ports", []),
            "exclude_ports": dst.get("exclude_ports", []),
        },
    }


# (rule, [(url, expect_proxied)])
CASES = [
    (rule("control", "both"), [("http://1.1.1.1/", True)]),
    (rule("inc443", include_ports=["443"]), [("https://1.1.1.1/", True), ("http://1.1.1.1/", False)]),
    (rule("exc80", exclude_ports=["80"]), [("http://1.1.1.1/", False), ("https://1.1.1.1/", True)]),
    (rule("inccidr", include_cidrs=["1.0.0.0/24"]), [("http://1.0.0.1/", True), ("http://1.1.1.1/", False)]),
    (rule("exccidr", exclude_cidrs=["1.1.1.0/24"]), [("http://1.1.1.1/", False), ("http://1.0.0.1/", True)]),
    (rule("udponly", "udp"), [("http://1.1.1.1/", False)]),
]


# UDP cases: a copy of python.exe (named so one rule matches it) runs
# UDP_PROBE, which sends datagrams from ONE socket to one or two peers and
# checks every reply comes back from the peer it asked, with its id.
# Proxied targets use UDP_ECHO_PORT (synthetic echo in Socks5Server);
# direct-excluded targets use real public DNS (port 53).
# (rule, ["ip:port", ...], expected (ip, port) tuples seen at SOCKS5 UDP relay)
UDP_CASES = [
    (rule("udp2dst", "udp"),
     [f"1.1.1.1:{UDP_ECHO_PORT}", f"8.8.8.8:{UDP_ECHO_PORT}"],
     {("1.1.1.1", UDP_ECHO_PORT), ("8.8.8.8", UDP_ECHO_PORT)}),
    (rule("udpexc", "udp", exclude_cidrs=["8.8.8.0/24"]),
     [f"1.1.1.1:{UDP_ECHO_PORT}", "8.8.8.8:53"],
     {("1.1.1.1", UDP_ECHO_PORT)}),
    (rule("udpport", "udp", include_ports=["5353"]),
     ["1.1.1.1:53"],
     set()),
]

# Decision record (v0.14 #2): a copy of python.exe named for this rule holds
# one proxied (1.1.1.1:80) and one rule-excluded (1.1.1.1:443) connection
# open while /api/tcp is read; then the rule is deleted and the proxied row
# must keep its recorded verdict instead of being recomputed as direct.
DECISION_RULE = rule("decide", exclude_ports=["443"])
# Rule conflict (v0.14 #4): a later rule for the same process, another group.
# It is shadowed: the first rule in config order decides group and filters,
# and /api rows name both in `conflict`. Deleted first, so the recorded
# decisions then predate the current config_version (stale).
DECISION_SHADOW = dict(rule("decide2"), process_name=DECISION_RULE["process_name"], proxy_group_id=1)

DECISION_PROBE = r"""
import socket, sys
try:
    a = socket.create_connection(("1.1.1.1", 80), timeout=10)
    b = socket.create_connection(("1.1.1.1", 443), timeout=10)
except OSError as e:
    print("ERR", e, flush=True)
    sys.exit(3)
print("OK", a.getsockname()[1], b.getsockname()[1], flush=True)
sys.stdin.readline()
"""

UDP_PROBE = r"""
import random, socket, struct, sys, time
targets = []
for raw in sys.argv[1:]:
    host, port = raw.split(":") if ":" in raw else (raw, "5354")
    targets.append((host, int(port)))
s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
s.settimeout(1.0)
# No bind, no wait: the first sendto() binds implicitly and goes out at once,
# before the SOCKET layer has handled the BIND. First-packet parking must hold
# it for the decision; a direct leak shows up as a peer missing at the relay.
def dns_query(txid, name):
    q = struct.pack("!HHHHHH", txid, 0x0100, 1, 0, 0, 0)
    for part in name.split("."):
        q += bytes([len(part)]) + part.encode()
    return q + b"\0" + struct.pack("!HH", 1, 1)
want = {}
for attempt in range(3):
    for host, port in targets:
        if (host, port) in want.values() and attempt == 0:
            continue
        txid = random.randint(1, 65535)
        want[txid] = (host, port)
        pkt = dns_query(txid, "example.com") if port == 53 else struct.pack("!H", txid) + b"pc-udp"
        s.sendto(pkt, (host, port))   # back to back, same socket
    got = {}
    deadline = time.time() + 3
    while time.time() < deadline and len(got) < len(targets):
        try:
            data, src = s.recvfrom(4096)
        except socket.timeout:
            continue
        if src[1] == 53 and len(data) >= 12:
            txid = struct.unpack("!H", data[:2])[0]
        elif data.startswith(b"pc-echo:") and len(data) >= 10:
            txid = struct.unpack("!H", data[8:10])[0]
        else:
            continue
        if txid not in want:
            continue
        if (src[0], src[1]) != want[txid]:
            print(f"WRONG-SOURCE txid={txid} asked={want[txid]} got={src[0]}:{src[1]}")
            sys.exit(3)
        got[f"{src[0]}:{src[1]}"] = txid
    if len(got) == len(targets):
        print("OK " + " ".join(sorted(got)))
        sys.exit(0)
print("TIMEOUT got=" + ",".join(sorted(got)))
sys.exit(4)
"""


# IPv6 block (v0.14 #5). The runner has no IPv6 route, so a documentation
# address (2001:db8:5::/64) is added on the default-route adapter with a
# permanent neighbor for V6_TARGET: a SYN to it really leaves on the wire and
# is never answered. Blocked -> the SYN gate answers with an RST (Windows
# retries a refused SYN a couple of times, ~2 s, before connect() fails with
# "refused"); not blocked -> the connect times out.
# (rule, expected TCP result, expect UDP datagrams dropped)
V6_LOCAL = "2001:db8:5::10"
V6_TARGET = "2001:db8:5::1"
V6_PROBE_TARGET = "2606:4700:4700::1111"   # group_service::ipv6_probe_url
V6_CASES = [
    (rule("v6block", "both"), "refused", True),
    (rule("v6exc", "both", exclude_ports=["80", "5353"]), "timeout", False),
    # IPv6 rule CIDRs (v0.14.2): an IPv6 exclude range goes direct, an include
    # list of IPv4 ranges does not cover IPv6, an IPv6 include range does.
    (rule("v6exccidr", "both", exclude_cidrs=["2001:db8:5::/64"]), "timeout", False),
    (rule("v6inc4", "both", include_cidrs=["1.0.0.0/24"]), "timeout", False),
    (rule("v6inc6", "both", include_cidrs=["2001:db8:5::/64", "1.0.0.0/24"]), "refused", True),
]

V6_PROBE = r"""
import socket, sys, time
target = sys.argv[1]
t = time.time()
s = socket.socket(socket.AF_INET6, socket.SOCK_STREAM)
s.settimeout(8)
try:
    s.connect((target, 80, 0, 0))
    r = "connected"
except ConnectionRefusedError:
    r = "refused"
except (socket.timeout, TimeoutError):
    r = "timeout"
except OSError as e:
    r = f"oserror:{e.errno}"
dt = time.time() - t
u = socket.socket(socket.AF_INET6, socket.SOCK_DGRAM)
for _ in range(3):
    u.sendto(b"proxyclaw-e2e", (target, 5353, 0, 0))
    time.sleep(0.05)
print(r, f"{dt:.2f}")
"""


V6_PROXY_PROBE = r"""
import socket, sys
s = socket.create_connection((sys.argv[1], 80), timeout=8)
s.sendall(b"hello")
s.settimeout(8)
data = b""
while True:
    chunk = s.recv(64)
    if not chunk:
        break
    data += chunk
print(data.decode(errors="replace"))
"""

V6_UDP_PROXY_PROBE = r"""
import socket, sys
target = sys.argv[1]
u = socket.socket(socket.AF_INET6, socket.SOCK_DGRAM)
u.settimeout(2)
for _ in range(3):
    u.sendto(b"hello6", (target, 5353, 0, 0))
    try:
        data, src = u.recvfrom(256)
    except (socket.timeout, TimeoutError):
        continue
    print(data.decode(errors="replace"), src[0], src[1])
    sys.exit(0)
print("timeout")
"""


def api_put(path: str, token: str, body: object) -> None:
    req = urllib.request.Request(API + path, data=json.dumps(body).encode(), method="PUT",
                                 headers={"X-ProxyClaw-Token": token,
                                          "Content-Type": "application/json"})
    with urllib.request.urlopen(req, timeout=10) as resp:
        resp.read()


def set_ipv6_mode(token: str, mode: str) -> None:
    cfg = api_get("/config", token)
    cfg["ipv6"] = {"mode": mode}
    api_put("/config", token, cfg)
    for _ in range(50):
        if api_get("/stats", token).get("ipv6", {}).get("mode") == mode:
            return
        time.sleep(0.1)
    raise RuntimeError(f"ipv6.mode did not become {mode}")


def _ps(cmd: str) -> subprocess.CompletedProcess:
    return subprocess.run(["powershell", "-NoProfile", "-NonInteractive", "-Command", cmd],
                          capture_output=True, text=True, timeout=60)


def v6_setup() -> str | None:
    """Add V6_LOCAL + a permanent neighbor for V6_TARGET. Returns an error or None."""
    r = _ps(
        "$ErrorActionPreference='Stop';"
        "$i=(Get-NetRoute -DestinationPrefix 0.0.0.0/0 | Sort-Object RouteMetric | Select-Object -First 1).InterfaceIndex;"
        f"New-NetIPAddress -InterfaceIndex $i -IPAddress {V6_LOCAL} -PrefixLength 64 -AddressFamily IPv6 | Out-Null;"
        f"New-NetNeighbor -InterfaceIndex $i -IPAddress {V6_TARGET} -LinkLayerAddress 02-00-5e-00-53-01 -State Permanent | Out-Null;"
        "for($n=0;$n -lt 40;$n++){"
        f"$a=Get-NetIPAddress -IPAddress {V6_LOCAL} -ErrorAction SilentlyContinue;"
        "if($a -and $a.AddressState -eq 'Preferred'){break}; Start-Sleep -Milliseconds 250};"
        f"(Get-NetIPAddress -IPAddress {V6_LOCAL}).AddressState")
    if r.returncode != 0 or "Preferred" not in r.stdout:
        return f"rc={r.returncode} out={r.stdout.strip()} err={r.stderr.strip()[-300:]}"
    return None


def v6_teardown() -> None:
    _ps(f"Get-NetNeighbor -IPAddress {V6_TARGET} -ErrorAction SilentlyContinue | Remove-NetNeighbor -Confirm:$false;"
        f"Get-NetIPAddress -IPAddress {V6_LOCAL} -ErrorAction SilentlyContinue | Remove-NetIPAddress -Confirm:$false")


def run_v6_proxy_case(probe: pathlib.Path, script: pathlib.Path, socks: "Socks5Server",
                      token: str, failures: list[str],
                      udp_script: pathlib.Path | None = None) -> None:
    """ipv6.mode = proxy: the IPv6 connect reaches the SOCKS5 server as ATYP 4."""
    try:
        set_ipv6_mode(token, "proxy")
    except Exception as e:
        _check(failures, "v6proxy mode switch", False, str(e))
        return
    try:
        socks.take()
        st0 = api_get("/stats", token).get("ipv6", {})
        res = subprocess.run([str(probe), str(script), V6_TARGET],
                             capture_output=True, text=True, timeout=30)
        time.sleep(0.3)
        st1 = api_get("/stats", token).get("ipv6", {})
        seen = socks.take()
        gate = {k: v - st0.get(k, 0) for k, v in st1.items() if isinstance(v, int)}
        ok = (res.stdout.strip() == "pc-v6-ok hello"
              and (V6_TARGET, 80) in seen
              and gate.get("syn_proxied", 0) >= 1 and gate.get("syn_allowed", 0) == 0)
        _check(failures, "e2e_v6block ipv6 proxy (ATYP 4)", ok,
               {"stdout": res.stdout.strip()[:80], "stderr": res.stderr.strip()[-300:],
                "seen": seen, "gate": gate, "available": st1.get("proxy_available")})
        if udp_script:
            socks.take_udp()
            s0 = api_get("/stats", token)
            res = subprocess.run([str(probe), str(udp_script), V6_TARGET],
                                 capture_output=True, text=True, timeout=30)
            time.sleep(0.3)
            s1 = api_get("/stats", token)
            seen_udp = socks.take_udp()
            delta = lambda k: s1.get(k, {}).get("udp", 0) - s0.get(k, {}).get("udp", 0)
            # The reply must come back from the real IPv6 source, not ::1.
            ok = (res.stdout.strip() == f"pc-v6u-ok hello6 {V6_TARGET} 5353"
                  and (V6_TARGET, 5353) in seen_udp
                  and delta("ipv6_proxied") >= 1 and delta("ipv6_blocked") == 0)
            _check(failures, "e2e_v6block ipv6 udp proxy (ATYP 4)", ok,
                   {"stdout": res.stdout.strip()[:80], "stderr": res.stderr.strip()[-300:],
                    "seen_udp": seen_udp, "proxied": delta("ipv6_proxied"),
                    "blocked": delta("ipv6_blocked")})
        run_v6_egress_case(probe, script, socks, token, failures)
    finally:
        socks.v6_rep = None
        try:
            set_ipv6_mode(token, "block")
        except Exception as e:
            _check(failures, "v6proxy mode restore", False, str(e))


def _egress(token: str, gid: int = 0) -> dict:
    for e in api_get("/stats", token).get("ipv6", {}).get("egress", []):
        if e.get("group_id") == gid:
            return e
    return {}


def run_v6_egress_case(probe: pathlib.Path, script: pathlib.Path, socks: "Socks5Server",
                       token: str, failures: list[str]) -> None:
    """ipv6.mode = proxy with a proxy that cannot reach IPv6: the first
    ATYP 4 refusal (REP 8) blocks the group's IPv6, so the next connect is
    refused at the SYN (the application would fall back to IPv4); the
    /test-ipv6 probe clears it on success and sets it on failure."""
    socks.v6_rep = 0x08
    socks.take()
    res = subprocess.run([str(probe), str(script), V6_TARGET],
                         capture_output=True, text=True, timeout=30)
    time.sleep(0.3)
    e = _egress(token)
    _check(failures, "e2e_v6egress first refusal marks", bool(e.get("unavailable")),
           {"egress": e, "stdout": res.stdout.strip()[:60], "seen": socks.take()})

    st0 = api_get("/stats", token).get("ipv6", {})
    t = time.time()
    res = subprocess.run([str(probe), str(script), V6_TARGET],
                         capture_output=True, text=True, timeout=30)
    secs = time.time() - t
    time.sleep(0.3)
    st1 = api_get("/stats", token).get("ipv6", {})
    seen = socks.take()
    gate = {k: v - st0.get(k, 0) for k, v in st1.items() if isinstance(v, int)}
    refused = "ConnectionRefusedError" in res.stderr or "10061" in res.stderr
    ok = (refused and (V6_TARGET, 80) not in seen and gate.get("syn_blocked", 0) >= 1
          and gate.get("syn_proxied", 0) == 0 and secs < 8)
    _check(failures, "e2e_v6egress marked group refused", ok,
           {"secs": round(secs, 2), "seen": seen, "gate": gate,
            "stderr": res.stderr.strip()[-160:]})

    socks.v6_rep = None
    r = api_post("/proxy-groups/0/test-ipv6", token)
    _check(failures, "e2e_v6egress probe ok clears",
           r.get("ipv6_available") is True and not _egress(token).get("unavailable"),
           {"result": r, "egress": _egress(token)})

    socks.v6_rep = 0x03
    r = api_post("/proxy-groups/0/test-ipv6", token)
    _check(failures, "e2e_v6egress probe failure marks",
           r.get("ipv6_available") is False and r.get("failed_stage") == "remote"
           and bool(_egress(token).get("unavailable")),
           {"result": r, "egress": _egress(token)})

    socks.v6_rep = None
    r = api_post("/proxy-groups/0/test-ipv6", token)
    _check(failures, "e2e_v6egress cleared again", not _egress(token).get("unavailable"),
           {"result": r, "egress": _egress(token)})


def run_v6_cases(probes: dict, script: pathlib.Path, token: str, failures: list[str],
                 proxy_script: pathlib.Path | None = None, socks: "Socks5Server | None" = None,
                 udp_proxy_script: pathlib.Path | None = None) -> None:
    err = v6_setup()
    if err:
        for r, _, _ in V6_CASES:
            _check(failures, f"{r['id']} ipv6 setup", False, err)
        return
    try:
        for r, want_tcp, want_udp_drop in V6_CASES:
            st0 = api_get("/stats", token)
            before = st0.get("ipv6_blocked", {})
            gate0 = st0.get("ipv6", {})
            res = subprocess.run([str(probes[r["id"]]), str(script), V6_TARGET],
                                 capture_output=True, text=True, timeout=30)
            time.sleep(0.3)
            st1 = api_get("/stats", token)
            after = st1.get("ipv6_blocked", {})
            gate = {k: v - gate0.get(k, 0) for k, v in st1.get("ipv6", {}).items() if isinstance(v, int)}
            out = res.stdout.split()
            got_tcp = out[0] if out else "none"
            secs = float(out[1]) if len(out) > 1 else 99.0
            udp_dropped = after.get("udp", 0) - before.get("udp", 0)
            tcp_blocked = after.get("tcp", 0) - before.get("tcp", 0)
            ok = (got_tcp == want_tcp
                  and (secs < 4.0 if want_tcp == "refused" else True)
                  and (udp_dropped >= 3) == want_udp_drop
                  and (tcp_blocked >= 1) == (want_tcp == "refused")
                  # a blocked flow must not leak a single SYN (retry after a TTL)
                  and (gate.get("syn_allowed", 0) == 0 if want_tcp == "refused" else True))
            _check(failures, f"{r['id']} ipv6", ok,
                   {"tcp": got_tcp, "secs": secs, "tcp_blocked": tcp_blocked,
                    "udp_dropped": udp_dropped, "gate": gate, "want": [want_tcp, want_udp_drop],
                    "stderr": res.stderr.strip()[-200:]})
        if proxy_script and socks:
            run_v6_proxy_case(probes["e2e_v6block"], proxy_script, socks, token, failures,
                              udp_proxy_script)
    finally:
        v6_teardown()


def api_get(path: str, token: str) -> object:
    req = urllib.request.Request(API + path, headers={"X-ProxyClaw-Token": token})
    with urllib.request.urlopen(req, timeout=3) as resp:
        return json.loads(resp.read())


def api_delete(path: str, token: str, timeout: float = 15) -> object:
    req = urllib.request.Request(API + path, method="DELETE",
                                 headers={"X-ProxyClaw-Token": token})
    with urllib.request.urlopen(req, timeout=timeout) as resp:
        return json.loads(resp.read())


def _wait_rows(pid: int, ports: list[int], token: str, timeout: float = 5.0) -> dict[int, dict]:
    """/api/tcp rows of `pid` keyed by local port, once all `ports` are listed."""
    deadline = time.time() + timeout
    rows: dict[int, dict] = {}
    while time.time() < deadline:
        rows = {r["local_port"]: r for r in api_get(f"/tcp?pid={pid}", token)}
        if all(p in rows for p in ports):
            break
        time.sleep(0.25)
    return rows


def _check(failures: list[str], name: str, ok: bool, detail: object) -> None:
    print(f"{'PASS' if ok else 'FAIL'} {name:<34} {json.dumps(detail, ensure_ascii=False)}")
    if not ok:
        failures.append(name)


def run_decision_case(probe: pathlib.Path, script: pathlib.Path, socks: "Socks5Server",
                      token: str, failures: list[str]) -> None:
    rid = DECISION_RULE["id"]
    socks.take()
    p = subprocess.Popen([str(probe), str(script)], stdin=subprocess.PIPE,
                         stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
    try:
        line = p.stdout.readline().split()
        if len(line) != 3 or line[0] != "OK":
            _check(failures, "decision probe connects", False,
                   {"stdout": line, "stderr": p.stderr.read()[-300:] if p.poll() is not None else ""})
            return
        port_px, port_dx = int(line[1]), int(line[2])
        time.sleep(0.3)
        _check(failures, "decision probe :80 via proxy", ("1.1.1.1", 80) in socks.take(), {})

        rows = _wait_rows(p.pid, [port_px, port_dx], token)
        px, dx = rows.get(port_px, {}), rows.get(port_dx, {})
        d_px, d_dx = px.get("decision") or {}, dx.get("decision") or {}
        _check(failures, "decision proxied row recorded",
               px.get("decision_source") == "recorded" and d_px.get("verdict") == "proxied"
               and d_px.get("reason") == "none" and d_px.get("rule_id") == rid
               and d_px.get("source") == "rule" and d_px.get("group") == 0
               and d_px.get("pid") == p.pid and px.get("proxy_status") == "PROXIED",
               {k: px.get(k) for k in ("proxy_status", "route_reason", "decision_source", "decision")})
        _check(failures, "decision excluded row recorded",
               dx.get("decision_source") == "recorded" and d_dx.get("verdict") == "direct"
               and d_dx.get("reason") == "rule_exclude_port" and d_dx.get("rule_id") == rid
               and dx.get("proxy_status") == "IGNORED" and dx.get("route_reason") == "rule_exclude_port",
               {k: dx.get(k) for k in ("proxy_status", "route_reason", "decision_source", "decision")})

        # Both rules match the probe; the first decides, the second is shadowed.
        want_conflict = {"manual": False, "winner": rid, "shadowed_rule_ids": [DECISION_SHADOW["id"]]}
        _check(failures, "conflict names winner + shadowed",
               px.get("conflict") == want_conflict and dx.get("conflict") == want_conflict
               and d_px.get("group") == 0,
               {"proxied": px.get("conflict"), "excluded": dx.get("conflict"), "group": d_px.get("group")})

        # Delete the shadowed rule: the conflict goes, the recorded decision
        # stays and is now older than the engine's config_version.
        api_delete(f"/auto-rules/{DECISION_SHADOW['id']}", token)
        listing: dict = {}
        deadline = time.time() + 5
        while time.time() < deadline:
            listing = api_get(f"/connections?pid={p.pid}", token)
            row = next((r for r in listing.get("tcp", []) if r.get("local_port") == port_px), {})
            if row and "conflict" not in row:
                break
            time.sleep(0.25)
        row = next((r for r in listing.get("tcp", []) if r.get("local_port") == port_px), {})
        d_row = row.get("decision") or {}
        _check(failures, "conflict gone, decision stale",
               bool(row) and "conflict" not in row and d_row.get("rule_id") == rid
               and d_row.get("config_version") == d_px.get("config_version")
               and isinstance(listing.get("config_version"), int)
               and listing["config_version"] > d_row.get("config_version", 1 << 62)
               and row.get("hijacked") is True,
               {"row": {k: row.get(k) for k in ("hijacked", "conflict", "decision")},
                "config_version": listing.get("config_version")})

        # Change the rules under the live connections: delete the rule.
        version_before = api_get("/stats", token).get("config_version")
        api_delete(f"/auto-rules/{rid}", token)
        deadline = time.time() + 5
        while time.time() < deadline:
            rows = _wait_rows(p.pid, [port_px, port_dx], token, timeout=1)
            if rows.get(port_px, {}).get("hijacked") is False:
                break
            time.sleep(0.25)
        px = rows.get(port_px, {})
        d_after = px.get("decision") or {}
        version_after = api_get("/stats", token).get("config_version")
        _check(failures, "decision survives rule delete",
               px.get("hijacked") is False and px.get("decision_source") == "recorded"
               and d_after.get("verdict") == "proxied" and px.get("proxy_status") == "PROXIED"
               and d_after.get("rule_id") == rid
               and d_after.get("config_version") == d_px.get("config_version")
               and isinstance(version_after, int) and isinstance(version_before, int)
               and version_after > version_before >= d_after.get("config_version", 1 << 62),
               {"row": {k: px.get(k) for k in ("hijacked", "proxy_status", "decision_source", "decision")},
                "config_version": [version_before, version_after]})
    finally:
        try:
            p.stdin.write("\n")
            p.stdin.flush()
        except OSError:
            pass
        try:
            p.wait(10)
        except subprocess.TimeoutExpired:
            p.kill()


def api_post(path: str, token: str, timeout: float = 15) -> object:
    req = urllib.request.Request(API + path, data=b"", method="POST",
                                 headers={"X-ProxyClaw-Token": token})
    with urllib.request.urlopen(req, timeout=timeout) as resp:
        return json.loads(resp.read())


# (group id, expect ok, expected failed_stage, expected detail prefix)
SPEED_CASES = [
    (0, True, None, "HTTP "),
    (1, True, None, "TLS"),
    (2, False, "connect", None),
    (3, True, None, "HTTP "),
    (4, False, "handshake", None),
]

AUTH_USER = "pc_e2e_user"
AUTH_PASS = "pc_e2e_secret_98765"
AUTH_RULE = {**rule("auth", "both"), "proxy_group_id": 3}
AUTH_CHECKS = 3  # TCP via auth proxy, UDP via auth proxy, password absent from log


# UDP port per family (#5): a proxied IPv4 socket keeps its decision while an
# unproxied process binds, then closes, an IPv6-only socket on the same port.
UDP_FAMILY_RULE = rule("udpfam", "udp")
UDP_FAMILY_CHECKS = 3   # before, while the IPv6 socket is bound, after it closed

UDP_FAMILY_V4 = r"""
import random, socket, struct, sys
s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
s.bind(("0.0.0.0", 0))
s.settimeout(1.0)
print("PORT", s.getsockname()[1], flush=True)
for _ in sys.stdin:
    txid = random.randint(1, 65535)
    q = struct.pack("!H", txid) + b"pc-fam"
    ok = False
    for attempt in range(3):
        s.sendto(q, ("1.1.1.1", 5354))
        try:
            while True:
                data, src = s.recvfrom(4096)
                if data.startswith(b"pc-echo:") and data[8:10] == q[:2]:
                    ok = src == ("1.1.1.1", 5354)
                    break
        except socket.timeout:
            continue
        break
    print("OK" if ok else "ERR", flush=True)
"""

UDP_FAMILY_V6 = r"""
import socket, sys
s = socket.socket(socket.AF_INET6, socket.SOCK_DGRAM)
s.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_V6ONLY, 1)
s.bind(("::", int(sys.argv[1])))
print("BOUND", flush=True)
sys.stdin.readline()
"""


def run_udp_family_case(probe: pathlib.Path, work: pathlib.Path, socks: "Socks5Server",
                        failures: list[str]) -> None:
    v4_script = work / "udp_family_v4.py"
    v4_script.write_text(UDP_FAMILY_V4, encoding="utf-8")
    v6_script = work / "udp_family_v6.py"
    v6_script.write_text(UDP_FAMILY_V6, encoding="utf-8")
    a = subprocess.Popen([str(probe), str(v4_script)], stdin=subprocess.PIPE,
                         stdout=subprocess.PIPE, text=True)
    b = None
    try:
        port = int(a.stdout.readline().split()[1])

        def ask(name: str) -> None:
            socks.take_udp()
            a.stdin.write("go\n")
            a.stdin.flush()
            got = a.stdout.readline().strip()
            time.sleep(0.3)
            relayed = ("1.1.1.1", UDP_ECHO_PORT) in socks.take_udp()
            _check(failures, name, got == "OK" and relayed,
                   {"port": port, "probe": got, "relayed": relayed})

        ask("e2e_udpfam v4 proxied")
        # Plain python.exe: no rule, so its BIND is decided direct.
        b = subprocess.Popen([sys.executable, str(v6_script), str(port)], stdin=subprocess.PIPE,
                             stdout=subprocess.PIPE, text=True)
        line = b.stdout.readline().strip()
        if line != "BOUND":
            _check(failures, "e2e_udpfam v6-only bind", False, {"port": port, "v6": line})
            return
        time.sleep(0.5)   # let the SOCKET layer see the BIND
        ask("e2e_udpfam v6 bind keeps v4")
        b.stdin.close()
        b.wait(10)
        time.sleep(0.5)   # ... and the CLOSE
        ask("e2e_udpfam v6 close keeps v4")
    finally:
        for p in (a, b):
            if p and p.poll() is None:
                p.kill()


# Per-process DNS core engine (v0.19 #1): TCP-only rules still intercept
# UDP:53 & TCP:53 (including private LAN router DNS 192.168.254.1:53), cache
# by TTL, answer AAAA NODATA when ipv6.mode == block, respect bypass_suffixes,
# return fail-closed SERVFAIL on unreachable proxy, and fall back to TCP when
# SOCKS5 refuses UDP ASSOCIATE.
DNS_TCP_RULE   = rule("dnstcp", "tcp")
DNS_DEAD_RULE  = {**rule("dnsdead", "tcp"), "proxy_group_id": 2}
DNS_TCPFB_RULE = {**rule("dnstcpfb", "tcp"), "proxy_group_id": 5}
DNS_CORE_CHECKS = 7

DNS_CORE_PROBE = r"""
import json, socket, struct, sys

mode, dst_ip, qname, txid_s = sys.argv[1:5]
txid = int(txid_s, 0)
qtype = 28 if mode == "udp_aaaa" else 1

def build_query(tid, name, qt):
    q = struct.pack("!HHHHHH", tid, 0x0100, 1, 0, 0, 0)
    for part in name.rstrip(".").split("."):
        q += bytes([len(part)]) + part.encode("ascii")
    return q + b"\0" + struct.pack("!HH", qt, 1)

pkt = build_query(txid, qname, qtype)
out = {"ok": False}
try:
    if mode.startswith("udp_"):
        s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        s.settimeout(8.0)
        try:
            for _ in range(2):
                s.sendto(pkt, (dst_ip, 53))
                try:
                    data, src = s.recvfrom(4096)
                except socket.timeout:
                    continue
                if len(data) >= 12 and struct.unpack("!H", data[:2])[0] == txid and (data[2] & 0x80):
                    out = {
                        "ok": True,
                        "src": [src[0], src[1]],
                        "rcode": data[3] & 0x0F,
                        "ancount": struct.unpack("!H", data[6:8])[0],
                    }
                    break
        finally:
            s.close()
    elif mode == "tcp_a":
        s = socket.create_connection((dst_ip, 53), timeout=10.0)
        s.settimeout(10.0)
        try:
            s.sendall(struct.pack("!H", len(pkt)) + pkt)
            hdr = b""
            while len(hdr) < 2:
                chunk = s.recv(2 - len(hdr))
                if not chunk:
                    raise EOFError("short tcp dns len")
                hdr += chunk
            rlen = struct.unpack("!H", hdr)[0]
            data = b""
            while len(data) < rlen:
                chunk = s.recv(rlen - len(data))
                if not chunk:
                    raise EOFError("short tcp dns body")
                data += chunk
            if len(data) >= 12 and struct.unpack("!H", data[:2])[0] == txid and (data[2] & 0x80):
                out = {
                    "ok": True,
                    "rcode": data[3] & 0x0F,
                    "ancount": struct.unpack("!H", data[6:8])[0],
                }
        finally:
            s.close()
except Exception as e:
    out["error"] = repr(e)
print(json.dumps(out))
"""


def _run_dns_probe(exe_path: pathlib.Path, script: pathlib.Path,
                   mode: str, dst_ip: str, qname: str, txid: int) -> dict:
    res = subprocess.run([str(exe_path), str(script), mode, dst_ip, qname, hex(txid)],
                         capture_output=True, text=True, timeout=30)
    try:
        return json.loads(res.stdout.strip().splitlines()[-1])
    except Exception:  # noqa: BLE001
        return {"ok": False, "rc": res.returncode, "stdout": res.stdout[-200:], "stderr": res.stderr[-200:]}


def run_dns_core_cases(dns_tcp_probe: pathlib.Path, dns_dead_probe: pathlib.Path,
                       dns_tcpfb_probe: pathlib.Path, work: pathlib.Path,
                       socks: "Socks5Server", tcp_only_socks: "Socks5Server",
                       token: str, failures: list[str]) -> None:
    script = work / "dns_core_probe.py"
    script.write_text(DNS_CORE_PROBE, encoding="utf-8")

    def dr_stats() -> dict:
        return api_get("/stats", token).get("dns_resolver") or {}

    # 1. TCP-only rule UDP:53 to private LAN router IP -> proxied & rewritten to 8.8.8.8:53.
    socks.take()
    socks.take_udp()
    st0 = dr_stats()
    r1 = _run_dns_probe(dns_tcp_probe, script, "udp_a", "192.168.254.1", "example.com", 0x3101)
    time.sleep(0.2)
    st1 = dr_stats()
    seen_udp1 = socks.take_udp()
    _check(failures, "e2e_dns udp:53 LAN on tcp rule",
           r1.get("ok") is True and r1.get("rcode") == 0 and r1.get("ancount", 0) >= 1
           and r1.get("src") == ["192.168.254.1", 53]
           and ("8.8.8.8", 53) in seen_udp1
           and st1.get("proxied_udp", 0) - st0.get("proxied_udp", 0) >= 1,
           {"reply": r1, "seen_udp": seen_udp1, "delta_udp": st1.get("proxied_udp", 0) - st0.get("proxied_udp", 0)})

    # 2. Second identical query hits DnsCache with new TXID and zero upstream traffic.
    socks.take_udp()
    st0 = dr_stats()
    r2 = _run_dns_probe(dns_tcp_probe, script, "udp_a", "192.168.254.1", "example.com", 0x3102)
    time.sleep(0.2)
    st1 = dr_stats()
    seen_udp2 = socks.take_udp()
    _check(failures, "e2e_dns ttl cache hit",
           r2.get("ok") is True and r2.get("rcode") == 0 and r2.get("ancount", 0) >= 1
           and not seen_udp2
           and st1.get("cache_hits", 0) - st0.get("cache_hits", 0) >= 1,
           {"reply": r2, "seen_udp": seen_udp2, "delta_hits": st1.get("cache_hits", 0) - st0.get("cache_hits", 0)})

    # 3. TCP:53 to private LAN router IP on TCP-only rule served via DnsResolver.
    socks.take()
    socks.take_udp()
    r3 = _run_dns_probe(dns_tcp_probe, script, "tcp_a", "192.168.254.1", "one.one.one.one", 0x3103)
    time.sleep(0.2)
    seen_tcp3, seen_udp3 = socks.take(), socks.take_udp()
    _check(failures, "e2e_dns tcp:53 LAN rewritten",
           r3.get("ok") is True and r3.get("rcode") == 0 and r3.get("ancount", 0) >= 1
           and (("8.8.8.8", 53) in seen_udp3 or ("8.8.8.8", 53) in seen_tcp3),
           {"reply": r3, "seen_tcp": seen_tcp3, "seen_udp": seen_udp3})

    # 4. ipv6.mode == block -> instant AAAA NODATA without hitting upstream.
    socks.take_udp()
    st0 = dr_stats()
    r4 = _run_dns_probe(dns_tcp_probe, script, "udp_aaaa", "192.168.254.1", "example.com", 0x3104)
    time.sleep(0.2)
    st1 = dr_stats()
    seen_udp4 = socks.take_udp()
    _check(failures, "e2e_dns ipv6 block AAAA NODATA",
           r4.get("ok") is True and r4.get("rcode") == 0 and r4.get("ancount") == 0
           and not seen_udp4
           and st1.get("blocked_aaaa", 0) - st0.get("blocked_aaaa", 0) >= 1,
           {"reply": r4, "seen_udp": seen_udp4, "delta_aaaa": st1.get("blocked_aaaa", 0) - st0.get("blocked_aaaa", 0)})

    # 5. Built-in (.lan) and custom (corp.pc-e2e.test) bypass_suffixes go direct.
    socks.take_udp()
    st0 = dr_stats()
    r5a = _run_dns_probe(dns_tcp_probe, script, "udp_a", "1.1.1.1", "router.lan", 0x3105)
    r5b = _run_dns_probe(dns_tcp_probe, script, "udp_a", "1.1.1.1", "app.corp.pc-e2e.test", 0x3106)
    time.sleep(0.2)
    st1 = dr_stats()
    seen_udp5 = socks.take_udp()
    _check(failures, "e2e_dns bypass suffixes direct",
           r5a.get("ok") is True and r5b.get("ok") is True
           and not seen_udp5
           and st1.get("bypassed", 0) - st0.get("bypassed", 0) >= 2,
           {"lan": r5a, "custom": r5b, "seen_udp": seen_udp5,
            "delta_bypassed": st1.get("bypassed", 0) - st0.get("bypassed", 0)})

    # 6. Dead upstream proxy -> fail-closed SERVFAIL (rcode 2), never direct leak.
    st0 = dr_stats()
    r6 = _run_dns_probe(dns_dead_probe, script, "udp_a", "192.168.254.1", "failclosed.example.com", 0x3107)
    time.sleep(0.2)
    st1 = dr_stats()
    _check(failures, "e2e_dns dead proxy SERVFAIL",
           r6.get("ok") is True and r6.get("rcode") == 2
           and st1.get("failed", 0) - st0.get("failed", 0) >= 1,
           {"reply": r6, "delta_failed": st1.get("failed", 0) - st0.get("failed", 0)})

    # 7. SOCKS5 refuses UDP ASSOCIATE -> automatic SOCKS5 TCP DNS fallback.
    tcp_only_socks.take()
    st0 = dr_stats()
    r7 = _run_dns_probe(dns_tcpfb_probe, script, "udp_a", "192.168.254.1", "cloudflare.com", 0x3108)
    time.sleep(0.2)
    st1 = dr_stats()
    seen_tcp7 = tcp_only_socks.take()
    _check(failures, "e2e_dns udp-refused tcp fallback",
           r7.get("ok") is True and r7.get("rcode") == 0 and r7.get("ancount", 0) >= 1
           and ("8.8.8.8", 53) in seen_tcp7
           and st1.get("tcp_fallbacks", 0) - st0.get("tcp_fallbacks", 0) >= 1
           and st1.get("proxied_tcp", 0) - st0.get("proxied_tcp", 0) >= 1,
           {"reply": r7, "seen_tcp": seen_tcp7,
            "delta_fb": st1.get("tcp_fallbacks", 0) - st0.get("tcp_fallbacks", 0),
            "delta_tcp": st1.get("proxied_tcp", 0) - st0.get("proxied_tcp", 0)})


DECISION_CHECKS = 6   # run_decision_case: via proxy, proxied row, excluded row, conflict, stale, survives delete
CHILD_EXCL_CHECKS = 3  # sibling proxied, excluded subtree direct, decision reason == rule_exclude_child

CHILD_EXCL_RULE = {
    "id": "e2e_child_ex", "name": "e2e_child_ex", "enabled": True,
    "process_name": "pc_tree_root.exe", "hack_tree": True, "protocol": "tcp",
    "proxy_group_id": 0, "dst_filter": {},
    "child_exclusions": [
        {"process_name": "pc_tree_excl.exe", "cmdline_pattern": "", "image_path_pattern": ""},
    ],
}


def run_child_exclusion_case(root_exe: pathlib.Path, excl_exe: pathlib.Path,
                             sibling_curl: pathlib.Path, leaf_curl: pathlib.Path,
                             work: pathlib.Path, socks: Socks5Server,
                             token: str, failures: list[str]) -> None:
    """Verify child-process-tree exclusions (v0.15 #1) end-to-end with WinDivert:
    - A non-excluded child under the rule root is proxied.
    - A grandchild under an excluded child goes direct and records rule_exclude_child.
    """
    # Step 1: root spawns sibling curl -> must go through SOCKS5.
    socks.take()
    res1 = subprocess.run(
        [str(root_exe), "-c",
         "import subprocess, sys; sys.exit(subprocess.call(sys.argv[1:]))",
         str(sibling_curl), "-s", "-k", "-o", os.devnull, "-w", "%{http_code}",
         "--noproxy", "*", "--connect-timeout", "10", "-m", "20", "http://1.1.1.1/"],
        capture_output=True, text=True, timeout=30,
    )
    time.sleep(0.3)
    seen1 = socks.take()
    _check(failures, "e2e_child_ex sibling proxied",
           res1.returncode == 0 and ("1.1.1.1", 80) in seen1,
           {"rc": res1.returncode, "http": res1.stdout, "seen": seen1})

    # Step 2: root -> excluded child -> leaf holds a TCP socket to 1.0.0.1:443
    # (direct) so we can verify both direct egress and /api/tcp decision record.
    hold_script = work / "child_excl_hold.py"
    hold_script.write_text(
        "import os, socket, sys\n"
        "s = socket.create_connection(('1.0.0.1', 443), timeout=10)\n"
        "print(f'READY {os.getpid()} {s.getsockname()[1]}', flush=True)\n"
        "sys.stdin.readline()\n"
        "s.close()\n",
        encoding="utf-8",
    )
    # Chain: root_exe -> excl_exe -> leaf_curl (direct HTTP) AND hold socket in excl_exe.
    socks.take()
    res2 = subprocess.run(
        [str(root_exe), "-c",
         "import subprocess, sys; sys.exit(subprocess.call(sys.argv[1:]))",
         str(excl_exe), "-c",
         "import subprocess, sys; sys.exit(subprocess.call(sys.argv[1:]))",
         str(leaf_curl), "-s", "-k", "-o", os.devnull, "-w", "%{http_code}",
         "--noproxy", "*", "--connect-timeout", "10", "-m", "20", "http://1.0.0.1/"],
        capture_output=True, text=True, timeout=30,
    )
    time.sleep(0.3)
    seen2 = socks.take()
    _check(failures, "e2e_child_ex excluded subtree direct",
           res2.returncode == 0 and ("1.0.0.1", 80) not in seen2,
           {"rc": res2.returncode, "http": res2.stdout, "seen": seen2})

    # Step 3: root -> excl_exe holds TCP 1.0.0.1:443; verify decision record in /api/tcp.
    socks.take()
    p = subprocess.Popen(
        [str(root_exe), "-c",
         "import subprocess, sys\n"
         "p = subprocess.Popen(sys.argv[1:], stdin=sys.stdin, stdout=sys.stdout)\n"
         "sys.exit(p.wait())\n",
         str(excl_exe), str(hold_script)],
        stdin=subprocess.PIPE, stdout=subprocess.PIPE, text=True,
    )
    try:
        line = p.stdout.readline().strip()
        if not line.startswith("READY "):
            _check(failures, "e2e_child_ex decision reason", False, {"line": line})
            return
        _, pid_s, port_s = line.split()
        excl_pid, excl_port = int(pid_s), int(port_s)
        time.sleep(0.3)
        rows = api_get(f"/tcp?pid={excl_pid}", token)
        row = next((r for r in rows if r.get("local_port") == excl_port), None)
        dec = (row or {}).get("decision") or {}
        seen3 = socks.take()
        _check(
            failures,
            "e2e_child_ex decision reason",
            row is not None
            and ("1.0.0.1", 443) not in seen3
            and row.get("proxy_status") == "IGNORED"
            and dec.get("reason") == "rule_exclude_child"
            and dec.get("rule_id") == CHILD_EXCL_RULE["id"],
            {"row": row, "seen": seen3},
        )
    finally:
        if p.stdin:
            try:
                p.stdin.write("\n")
                p.stdin.flush()
            except OSError:
                pass
        try:
            p.wait(10)
        except subprocess.TimeoutExpired:
            p.kill()


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--exe", required=True, type=pathlib.Path)
    ap.add_argument("--keep", action="store_true", help="keep the temp dir")
    args = ap.parse_args()

    if not ctypes.windll.shell32.IsUserAnAdmin():
        print("SKIP: needs an elevated shell (WinDivert)")
        return 2

    exe = args.exe.resolve()
    work = pathlib.Path(tempfile.mkdtemp(prefix="pc_e2e_rules_"))
    socks = Socks5Server()
    auth_socks = Socks5Server(auth=(AUTH_USER, AUTH_PASS))
    tcp_only_socks = Socks5Server(refuse_udp=True)
    token = secrets.token_hex(32)

    all_rules = (
        [c[0] for c in CASES] + [c[0] for c in UDP_CASES] + [c[0] for c in V6_CASES]
        + [DECISION_RULE, DECISION_SHADOW, UDP_FAMILY_RULE, CHILD_EXCL_RULE, AUTH_RULE,
           DNS_TCP_RULE, DNS_DEAD_RULE, DNS_TCPFB_RULE]
    )
    config = {
        "version": 2,
        "default_proxy": {"type": "socks5", "host": "127.0.0.1", "port": socks.port},
        "proxy_groups": [
            {"id": 0, "name": "default", "host": "127.0.0.1", "port": socks.port,
             "type": "socks5", "test_url": "http://1.1.1.1/"},
            # speed-test cases: domain proxy host + https target, and a dead proxy
            {"id": 1, "name": "bydomain", "host": "localhost", "port": socks.port,
             "type": "socks5", "test_url": "https://1.1.1.1/"},
            {"id": 2, "name": "dead", "host": "127.0.0.1", "port": 1,
             "type": "socks5", "test_url": "http://1.1.1.1/"},
            # RFC 1929 authenticated proxy: valid credentials (id 3) and wrong password (id 4)
            {"id": 3, "name": "authed", "host": "127.0.0.1", "port": auth_socks.port,
             "type": "socks5", "test_url": "http://1.1.1.1/",
             "user": AUTH_USER, "password": AUTH_PASS},
            {"id": 4, "name": "badauth", "host": "127.0.0.1", "port": auth_socks.port,
             "type": "socks5", "test_url": "http://1.1.1.1/",
             "user": AUTH_USER, "password": "wrong_password"},
            # UDP ASSOCIATE refused -> tests automatic SOCKS5 TCP DNS fallback (id 5)
            {"id": 5, "name": "tcponly", "host": "127.0.0.1", "port": tcp_only_socks.port,
             "type": "socks5", "test_url": "http://1.1.1.1/"},
        ],
        "next_group_id": 6,
        "auto_rules": all_rules,
        "log_level": "debug",
        "dns": {"enabled": False, "bypass_suffixes": ["corp.pc-e2e.test"]},
    }
    cfg_path = work / "proxyclaw.json"
    cfg_path.write_text(json.dumps(config, indent=2), encoding="utf-8")

    probes = {}
    for r, _ in CASES:
        dst = work / r["process_name"]
        shutil.copy2(SYSTEM_CURL, dst)
        probes[r["id"]] = dst
    auth_curl = work / AUTH_RULE["process_name"]
    shutil.copy2(SYSTEM_CURL, auth_curl)

    # python.exe finds its DLL next to itself, so the renamed copy lives in
    # the interpreter's own directory.
    py_dir = pathlib.Path(sys.executable).resolve().parent
    udp_script = work / "udp_probe.py"
    udp_script.write_text(UDP_PROBE, encoding="utf-8")
    udp_probes = {}
    for r, _, _ in UDP_CASES:
        dst = py_dir / r["process_name"]
        shutil.copy2(sys.executable, dst)
        udp_probes[r["id"]] = dst
    v6_script = work / "v6_probe.py"
    v6_script.write_text(V6_PROBE, encoding="utf-8")
    v6_proxy_script = work / "v6_proxy_probe.py"
    v6_proxy_script.write_text(V6_PROXY_PROBE, encoding="utf-8")
    v6_udp_proxy_script = work / "v6_udp_proxy_probe.py"
    v6_udp_proxy_script.write_text(V6_UDP_PROXY_PROBE, encoding="utf-8")
    for r, _, _ in V6_CASES:
        dst = py_dir / r["process_name"]
        shutil.copy2(sys.executable, dst)
        udp_probes[r["id"]] = dst
    decision_script = work / "decision_probe.py"
    decision_script.write_text(DECISION_PROBE, encoding="utf-8")
    decision_probe = py_dir / DECISION_RULE["process_name"]
    shutil.copy2(sys.executable, decision_probe)
    udp_probes[DECISION_RULE["id"]] = decision_probe   # removed with the UDP probes
    udp_family_probe = py_dir / UDP_FAMILY_RULE["process_name"]
    shutil.copy2(sys.executable, udp_family_probe)
    udp_probes[UDP_FAMILY_RULE["id"]] = udp_family_probe
    child_root_probe = py_dir / CHILD_EXCL_RULE["process_name"]
    shutil.copy2(sys.executable, child_root_probe)
    udp_probes["child_root"] = child_root_probe
    child_excl_probe = py_dir / "pc_tree_excl.exe"
    shutil.copy2(sys.executable, child_excl_probe)
    udp_probes["child_excl"] = child_excl_probe
    child_sibling_curl = work / "pc_tree_sibling.exe"
    shutil.copy2(SYSTEM_CURL, child_sibling_curl)
    child_leaf_curl = work / "pc_tree_leaf.exe"
    shutil.copy2(SYSTEM_CURL, child_leaf_curl)
    auth_py_probe = py_dir / AUTH_RULE["process_name"]
    shutil.copy2(sys.executable, auth_py_probe)
    udp_probes[AUTH_RULE["id"]] = auth_py_probe
    dns_tcp_probe = py_dir / DNS_TCP_RULE["process_name"]
    shutil.copy2(sys.executable, dns_tcp_probe)
    udp_probes[DNS_TCP_RULE["id"]] = dns_tcp_probe
    dns_dead_probe = py_dir / DNS_DEAD_RULE["process_name"]
    shutil.copy2(sys.executable, dns_dead_probe)
    udp_probes[DNS_DEAD_RULE["id"]] = dns_dead_probe
    dns_tcpfb_probe = py_dir / DNS_TCPFB_RULE["process_name"]
    shutil.copy2(sys.executable, dns_tcpfb_probe)
    udp_probes[DNS_TCPFB_RULE["id"]] = dns_tcpfb_probe

    env = dict(os.environ, PROXYCLAW_API_TOKEN=token)
    proc = subprocess.Popen([str(exe), "--minimized", "--dev-hooks", "--config", str(cfg_path)],
                            cwd=exe.parent, env=env)
    failures: list[str] = []
    try:
        deadline = time.time() + 60
        while True:
            if proc.poll() is not None:
                raise RuntimeError(f"proxyclaw.exe exited early with {proc.returncode}")
            try:
                rules = api_get("/auto-rules", token)
                # tree_ready: initial process rundown verified (builds
                # without the flag are not waited on).
                if (len(rules) >= len(all_rules)
                        and api_get("/stats", token).get("tree_ready", True)):
                    break
            except Exception:
                pass
            if time.time() > deadline:
                raise RuntimeError("proxyclaw API / process tree not ready in 60s")
            time.sleep(0.5)
        time.sleep(2)  # let the WinDivert layers settle

        for r, checks in CASES:
            for url, expect_proxied in checks:
                socks.take()
                cmd = [str(probes[r["id"]]), "-s", "-k", "-o", os.devnull,
                       "-w", "%{http_code}", "--noproxy", "*",
                       "--connect-timeout", "10", "-m", "20", url]
                res = subprocess.run(cmd, capture_output=True, text=True)
                time.sleep(0.3)
                seen = socks.take()
                host = url.split("/")[2]
                port = 443 if url.startswith("https") else 80
                proxied = (host, port) in seen
                ok = res.returncode == 0 and proxied == expect_proxied
                verdict = "PASS" if ok else "FAIL"
                print(f"{verdict} {r['id']:<12} {url:<20} expect={'proxy' if expect_proxied else 'direct'}"
                      f" got={'proxy' if proxied else 'direct'} curl_rc={res.returncode} http={res.stdout}")
                if not ok:
                    failures.append(f"{r['id']} {url}")
        for gid, want_ok, want_stage, want_detail in SPEED_CASES:
            try:
                res = api_post(f"/proxy-groups/{gid}/test", token)
            except Exception as e:  # noqa: BLE001
                res = {"error": repr(e)}
            ok = ("latency_ms" in res) == want_ok
            if want_ok:
                ok = ok and len(res.get("stages", [])) == 5 and str(res.get("detail", "")).startswith(want_detail)
            else:
                ok = ok and res.get("failed_stage") == want_stage
            verdict = "PASS" if ok else "FAIL"
            print(f"{verdict} speedtest g{gid} {json.dumps(res, ensure_ascii=False)}")
            if not ok:
                failures.append(f"speedtest g{gid}")

        # RFC 1929 authenticated SOCKS5 TCP + UDP relay checks.
        auth_socks.take()
        res = subprocess.run(
            [str(auth_curl), "-s", "-k", "-o", os.devnull, "-w", "%{http_code}",
             "--noproxy", "*", "--connect-timeout", "10", "-m", "20", "http://1.1.1.1/"],
            capture_output=True, text=True,
        )
        time.sleep(0.3)
        seen_auth = auth_socks.take()
        _check(failures, "e2e_auth tcp",
               res.returncode == 0 and ("1.1.1.1", 80) in seen_auth,
               {"rc": res.returncode, "http": res.stdout, "seen": seen_auth})

        auth_socks.take_udp()
        res = subprocess.run([str(auth_py_probe), str(udp_script), f"1.1.1.1:{UDP_ECHO_PORT}"],
                             capture_output=True, text=True, timeout=30)
        time.sleep(0.3)
        relayed_auth = set(auth_socks.take_udp())
        _check(failures, "e2e_auth udp",
               res.returncode == 0 and ("1.1.1.1", UDP_ECHO_PORT) in relayed_auth,
               {"rc": res.returncode, "relayed": sorted(relayed_auth),
                "stdout": res.stdout.strip(), "stderr": res.stderr.strip()[-160:]})

        for r, servers, expect_relayed in UDP_CASES:
            socks.take_udp()
            res = subprocess.run([str(udp_probes[r["id"]]), str(udp_script), *servers],
                                 capture_output=True, text=True, timeout=30)
            time.sleep(0.3)
            relayed = set(socks.take_udp())
            ok = res.returncode == 0 and relayed == expect_relayed
            verdict = "PASS" if ok else "FAIL"
            print(f"{verdict} {r['id']:<12} udp {','.join(servers):<28} expect_relayed={sorted(expect_relayed)}"
                  f" got_relayed={sorted(relayed)} probe_rc={res.returncode} {res.stdout.strip()} {res.stderr.strip()[-200:]}")
            if not ok:
                failures.append(f"{r['id']} udp")

        run_dns_core_cases(dns_tcp_probe, dns_dead_probe, dns_tcpfb_probe,
                           work, socks, tcp_only_socks, token, failures)

        run_v6_cases(udp_probes, v6_script, token, failures, v6_proxy_script, socks,
                     v6_udp_proxy_script)

        run_udp_family_case(udp_family_probe, work, socks, failures)

        run_child_exclusion_case(child_root_probe, child_excl_probe,
                                 child_sibling_curl, child_leaf_curl,
                                 work, socks, token, failures)

        # Last: it deletes its rules.
        decision_failures: list[str] = []
        run_decision_case(decision_probe, decision_script, socks, token, decision_failures)
        failures.extend(decision_failures)
    finally:
        proc.terminate()
        try:
            proc.wait(10)
        except subprocess.TimeoutExpired:
            proc.kill()
        log = exe.parent / "proxyclaw.log"
        log_text = log.read_text(encoding="utf-8", errors="replace") if log.exists() else ""
        _check(failures, "e2e_auth password not logged",
               AUTH_PASS not in log_text and "wrong_password" not in log_text,
               {"log_exists": log.exists()})
        if failures and log.exists():
            print("---- proxyclaw.log (WD-SOCKET / RULE / DNS lines, last 80) ----")
            lines = [l for l in log_text.splitlines()
                     if "WD-SOCKET" in l or "[RULE]" in l or "[E]" in l or "UDP" in l
                     or "V6" in l or "IPv6" in l or "SOCKS5" in l or "DNS" in l]
            print("\n".join(lines[-80:]))
        for path in udp_probes.values():
            path.unlink(missing_ok=True)
        if not args.keep:
            shutil.rmtree(work, ignore_errors=True)

    total = (sum(len(c[1]) for c in CASES) + len(UDP_CASES) + len(V6_CASES) + 2 + len(SPEED_CASES)
             + DECISION_CHECKS + UDP_FAMILY_CHECKS + CHILD_EXCL_CHECKS + AUTH_CHECKS
             + DNS_CORE_CHECKS)
    print(f"{total - len(failures)}/{total} passed")
    return 1 if failures else 0


if __name__ == "__main__":
    sys.exit(main())
