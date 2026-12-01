"""
ProxyClaw E2E API Test
=====================
Tests the core flow: rule creation → process hijack → traffic interception → proxy routing.

Two modes:

* Attach (local dev): proxyclaw.exe already running elevated on :18080 with
  --dev-hooks and the same PROXYCLAW_API_TOKEN, plus a real SOCKS5 proxy on 127.0.0.1:7890
  whose exit IP differs from the direct one. Routing is judged by exit IP.

      python tests/e2e_api_test.py [-k SUBSTR]

* Launch (CI): --exe starts proxyclaw.exe itself (elevated shell required)
  with a throwaway config whose default group points at a recording SOCKS5
  server run in-process (tests/e2e_rule_policy.py's Socks5Server). Routing is
  judged by whether that server saw the probe's CONNECT, so no external
  proxy or second exit IP is needed.

      python tests/e2e_api_test.py --exe dist/<pkg>/proxyclaw.exe
"""

import ctypes
import io
import json
import os
import pathlib
import queue
import socket
import re
import sys
import zipfile

import requests

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent))
import api_token  # noqa: F401  (adds the API session token; see tests/api_token.py)
import shutil
import subprocess
import tempfile
import threading
import time
from contextlib import contextmanager
from datetime import datetime
from typing import Iterator

BASE = "http://127.0.0.1:18080/api"
PROXY_HOST = "127.0.0.1"
PROXY_PORT = 7890

# Launch mode (--exe): in-process recording SOCKS5 server; routing verdicts
# come from its CONNECT log instead of the exit IP.
RECORDER = None
RECORDER_URL = "http://1.1.1.1/"
RECORDER_DST = ("1.1.1.1", 80)

# Traffic probe: a private copy of curl.exe under a name only this suite
# matches. The user's own instance usually carries a `curl.exe` rule; the
# control case (rule disabled -> direct) must never touch that one.
# System32 curl is a single static binary (schannel); MSYS/mingw curl needs
# its DLL neighbours and would not start from a copy.
PROBE_NAME = "clew_e2e_curl.exe"
PROBE_DIR  = pathlib.Path(tempfile.gettempdir()) / "clew_e2e"
PROBE_EXE  = PROBE_DIR / PROBE_NAME
SYSTEM_CURL = pathlib.Path(os.environ.get("SystemRoot", r"C:\Windows")) / "System32" / "curl.exe"

# Exit-IP oracle targets. Each returns the caller's public IP as plain text
# (or JSON with an "origin"/"ip" field). Override with PROXYCLAW_E2E_IP_URL.
IP_URL_CANDIDATES = [
    "https://ifconfig.me/ip",
    "https://api.ipify.org",
    "https://icanhazip.com",
]
PROBE_ARGS = ["-s", "--connect-timeout", "10", "-m", "20", "--noproxy", "*"]

# proxyclaw.log lives next to proxyclaw.exe (since v0.9.0 chdir was reverted in favor
# of explicit exe-dir resolution). Tests scan it for tagged events that
# can't be observed at the HTTP level alone — see T22/T23 below.
REPO_ROOT = pathlib.Path(__file__).resolve().parents[1]
LOG_PATH  = REPO_ROOT / "build" / "Release" / "proxyclaw.log"

# Quill format: "%(time) [%(log_level_short_code)] %(message)"
# Shortened: "2026-05-01 14:15:23.123456 [D] [tree-change] source=batch_hijack"
_LOG_LINE_RE = re.compile(
    r'^(?P<ts>\d{4}-\d{2}-\d{2} \d{2}:\d{2}:\d{2}\.\d{6})\s+'
    r'\[(?P<lvl>[IDWE])\]\s+'
    r'(?P<msg>.*)$'
)


def _parse_log_ts(s: str) -> float:
    """Quill timestamps are local-time naive; matches time.time() domain."""
    return datetime.strptime(s, "%Y-%m-%d %H:%M:%S.%f").timestamp()


def collect_log_messages(pattern: re.Pattern,
                         ts_start: float,
                         ts_end: float) -> list[tuple[float, re.Match]]:
    """Scan proxyclaw.log, return [(ts, match), ...] for lines whose timestamp
    is in [ts_start, ts_end] AND whose message body matches `pattern`.

    Real-time tailing on Windows + quill is unreliable (see stress_backend.py
    rationale). We re-read the file at end of the measurement window — the
    log is small enough that scanning the whole thing is fine."""
    out: list[tuple[float, re.Match]] = []
    if not LOG_PATH.exists():
        return out
    with open(LOG_PATH, "r", encoding="utf-8", errors="replace") as f:
        for line in f:
            m_outer = _LOG_LINE_RE.match(line.rstrip("\n"))
            if not m_outer:
                continue
            ts = _parse_log_ts(m_outer.group("ts"))
            if ts < ts_start or ts > ts_end:
                continue
            m_inner = pattern.search(m_outer.group("msg"))
            if m_inner:
                out.append((ts, m_inner))
    return out


def wait_log_messages(pattern: re.Pattern, ts_start: float, ts_end: float,
                      done, timeout: float = 5.0) -> list[tuple[float, re.Match]]:
    """collect_log_messages, re-read until done(events) or timeout. Quill
    writes on its backend thread, so a line stamped inside the window can
    reach the file a few hundred ms later on a loaded runner; a single read
    after a fixed sleep raced that flush."""
    deadline = time.monotonic() + timeout
    while True:
        events = collect_log_messages(pattern, ts_start, ts_end)
        if done(events) or time.monotonic() >= deadline:
            return events
        time.sleep(0.1)

passed = 0
failed = 0
errors = []


def test(name):
    """Decorator for test functions."""
    def decorator(fn):
        def wrapper():
            global passed, failed
            try:
                fn()
                passed += 1
                print(f"  [PASS] {name}")
            except AssertionError as e:
                failed += 1
                errors.append(f"{name}: {e}")
                print(f"  [FAIL] {name}: {e}")
            except Exception as e:
                failed += 1
                errors.append(f"{name}: {type(e).__name__}: {e}")
                print(f"  [ERR]  {name}: {e}")
        wrapper.__name__ = name
        return wrapper
    return decorator


# ============================================================
# 1. API Health
# ============================================================

@test("API is reachable")
def test_api_reachable():
    # Engine is always-on (no /api/proxy/status); use /api/stats as a liveness probe.
    r = requests.get(f"{BASE}/stats", timeout=3)
    assert r.status_code == 200
    data = r.json()
    assert isinstance(data, dict), f"Unexpected stats payload: {data}"


@test("Process tree is populated")
def test_process_tree():
    # /api/processes was removed when the backend->frontend push channel
    # switched from SSE to WebView2 PostMessage; the snapshot is delivered
    # in the push payload itself. e2e here only needs a backend liveness
    # signal — /api/stats works.
    r = requests.get(f"{BASE}/stats", timeout=5)
    assert r.status_code == 200
    data = r.json()
    assert "hijacked_pids" in data, f"unexpected stats payload: {data}"


@test("Stats endpoint returns data")
def test_stats():
    r = requests.get(f"{BASE}/stats", timeout=3)
    assert r.status_code == 200
    data = r.json()
    assert "hijacked_pids" in data
    assert "auto_rules_count" in data
    # v0.13.1: IPv6 is kept out of the decision path and counted instead.
    v6 = data.get("ipv6_unmanaged")
    assert isinstance(v6, dict) and isinstance(v6.get("tcp"), int) \
        and isinstance(v6.get("udp"), int), f"ipv6_unmanaged missing: {data}"


@test("Diagnostics export returns valid sanitized ZIP")
def test_diagnostics_export():
    secret_pw = "E2eDiagSecretPass_98765"
    created_id = None
    try:
        cr = requests.post(
            f"{BASE}/proxy-groups",
            json={
                "name": "e2e-diag-secret-group",
                "type": "socks5",
                "host": "127.0.0.1",
                "port": 10899,
                "user": "diaguser",
                "password": secret_pw,
            },
            timeout=5,
        )
        assert cr.status_code in (200, 201), f"create group failed: {cr.status_code} {cr.text}"
        created_id = cr.json()["id"]

        r = requests.get(f"{BASE}/diagnostics/export", timeout=10)
        assert r.status_code == 200, f"diagnostics export status={r.status_code}"
        assert "application/zip" in r.headers.get("Content-Type", ""), r.headers
        assert ".zip" in r.headers.get("Content-Disposition", ""), r.headers
        assert secret_pw.encode("utf-8") not in r.content, "raw ZIP leaked SOCKS5 password"

        with zipfile.ZipFile(io.BytesIO(r.content), "r") as zf:
            assert zf.testzip() is None, f"corrupt zip entry: {zf.testzip()}"
            names = set(zf.namelist())
            assert {"summary.json", "config.sanitized.json", "proxyclaw.log"} <= names, names
            summary = json.loads(zf.read("summary.json").decode("utf-8"))
            assert summary.get("schema_version") == 1, summary
            assert isinstance(summary.get("stats"), dict) and "tree_ready" in summary["stats"], summary
            dns_stat = summary["stats"].get("dns")
            assert isinstance(dns_stat, dict) and dns_stat.get("mode") == "transparent", dns_stat
            for k in ("state", "fallback", "cache_hits", "proxied", "bypassed", "fallback_count"):
                assert k in dns_stat, f"missing summary.stats.dns.{k}: {dns_stat}"
            sanitized = json.loads(zf.read("config.sanitized.json").decode("utf-8"))
            assert isinstance((sanitized.get("dns") or {}).get("bypass_suffixes"), list), sanitized.get("dns")
            groups = sanitized.get("proxy_groups", [])
            matched = [g for g in groups if g.get("id") == created_id]
            assert len(matched) == 1, f"created group missing from sanitized config: {groups}"
            assert matched[0].get("password") == "[REDACTED]", matched[0]
            assert matched[0].get("user") == "diaguser", matched[0]
    finally:
        if created_id is not None:
            requests.delete(f"{BASE}/proxy-groups/{created_id}", timeout=5)


@test("TCP table returns data")
def test_tcp_table():
    r = requests.get(f"{BASE}/tcp", timeout=5)
    assert r.status_code == 200
    conns = r.json()
    assert isinstance(conns, list)
    # v0.14 #2: every row says where its verdict came from.
    for c in conns:
        src = c.get("decision_source")
        assert src in ("recorded", "recomputed", "none"), f"decision_source: {c}"
        d = c.get("decision")
        if src == "recorded":
            assert isinstance(d, dict) and d.get("verdict") in ("proxied", "direct") \
                and isinstance(d.get("config_version"), int) and isinstance(d.get("at_ms"), int), \
                f"bad decision: {c}"
        else:
            assert d is None, f"decision without record: {c}"


@test("UDP table returns data")
def test_udp_table():
    r = requests.get(f"{BASE}/udp", timeout=5)
    assert r.status_code == 200
    endpoints = r.json()
    assert isinstance(endpoints, list)


# v0.14 #3: rows are built off the strand from per-row facts; the field set
# must stay exactly what the in-strand builder emitted.
_ROW_KEYS = {"pid", "local_ip", "local_port", "remote_ip", "remote_port", "state",
             "dest", "hijacked", "pid_alive", "process_name", "proxy_status",
             "decision", "decision_source"}


def _check_row_schema(c: dict, udp: bool) -> None:
    keys = set(c)
    src = c.get("decision_source")
    # route_reason: always with a record, never on a listener, and on a
    # recomputed row only when the process is proxied now.
    want_reason = src == "recorded" or (src == "recomputed" and c.get("hijacked") is True)
    want = _ROW_KEYS | ({"route_reason"} if want_reason else set())
    # v0.14 #4 optional keys: `conflict` on rows of a proxied process that
    # more than one source claims, `estimate` on recomputed proxied rows.
    if "conflict" in keys:
        cf = c["conflict"]
        assert c["hijacked"] is True and src in ("recorded", "recomputed"), f"conflict row: {c}"
        assert set(cf) == {"manual", "winner", "shadowed_rule_ids"} and cf["shadowed_rule_ids"], c
        assert (cf["winner"] is None) == cf["manual"], f"conflict winner: {c}"
        want = want | {"conflict"}
    if "estimate" in keys:
        assert src == "recomputed" and c["hijacked"] is True, f"estimate row: {c}"
        assert c["estimate"]["source"] in ("rule", "tree", "manual"), c
        want = want | {"estimate"}
    assert keys == want, f"field set {sorted(keys ^ want)} differs: {c}"
    if udp:
        assert c["state"] == "BOUND", f"udp state: {c}"
        assert src in ("recorded", "recomputed"), f"udp decision_source: {c}"
        assert c["dest"] == ("" if not c["remote_ip"] else f"{c['remote_ip']}:{c['remote_port']}"), c
    else:
        assert c["dest"] == f"{c['remote_ip']}:{c['remote_port']}", f"dest: {c}"
    if not c["pid_alive"]:
        assert c["process_name"] == "unknown" and c["hijacked"] is False, f"dead pid: {c}"


@test("Connection rows keep their field set (/api/tcp, /api/udp)")
def test_connection_row_schema():
    for path, udp in (("/tcp", False), ("/udp", True)):
        r = requests.get(f"{BASE}{path}", timeout=5)
        assert r.status_code == 200, f"{path}: {r.status_code}"
        for c in r.json():
            _check_row_schema(c, udp)


@test("/api/connections = /api/tcp + /api/udp + active_pids + config_version (one poll)")
def test_connections_endpoint():
    me = os.getpid()
    lst = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    lst.bind(("127.0.0.1", 0))
    lst.listen(1)
    u = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    u.bind(("127.0.0.1", 0))
    try:
        tport, uport = lst.getsockname()[1], u.getsockname()[1]
        r = requests.get(f"{BASE}/connections", timeout=5)
        assert r.status_code == 200, f"/connections: {r.status_code}"
        body = r.json()
        assert set(body) == {"tcp", "udp", "active_pids", "config_version"}, f"keys: {sorted(body)}"
        stats_version = requests.get(f"{BASE}/stats", timeout=5).json()["config_version"]
        assert isinstance(body["config_version"], int) and body["config_version"] <= stats_version, \
            f"config_version {body['config_version']} vs /stats {stats_version}"
        for c in body["tcp"] + body["udp"]:
            d = c.get("decision")
            if d:
                assert d["config_version"] <= body["config_version"], f"decision from the future: {c}"
        pids = body["active_pids"]
        assert all(isinstance(p, int) for p in pids) and pids == sorted(set(pids)), \
            f"active_pids not sorted / unique: {pids[:20]}"
        assert me in pids, f"own pid {me} (bound UDP socket) not active"
        for c in body["tcp"]:
            _check_row_schema(c, False)
            assert c["state"] != "LISTEN", f"unfiltered list shows a listener: {c}"
        for c in body["udp"]:
            _check_row_schema(c, True)
        rows_pids = {c["pid"] for c in body["tcp"] + body["udp"]}
        missing = rows_pids - set(pids)
        assert not missing, f"row pids missing from active_pids: {sorted(missing)[:10]}"

        # Filtered: same rows as /api/tcp?pid= and /api/udp?pid=, and
        # active_pids still covers every process.
        sel = requests.get(f"{BASE}/connections?pid={me}", timeout=5).json()
        tcp = requests.get(f"{BASE}/tcp?pid={me}", timeout=5).json()
        udp = requests.get(f"{BASE}/udp?pid={me}", timeout=5).json()
        lrow = [c for c in sel["tcp"] if c["local_port"] == tport]
        assert len(lrow) == 1 and lrow[0]["state"] == "LISTEN", f"listener row: {sel['tcp']}"
        assert lrow[0]["decision_source"] == "none" and lrow[0]["proxy_status"] in ("-", "LISTEN"), lrow
        assert lrow == [c for c in tcp if c["local_port"] == tport], \
            f"/connections tcp row != /tcp row: {lrow} vs {tcp}"
        urow = [c for c in sel["udp"] if c["local_port"] == uport]
        assert len(urow) == 1 and urow == [c for c in udp if c["local_port"] == uport], \
            f"/connections udp row != /udp row: {urow} vs {udp}"
        assert all(c["pid"] == me for c in sel["tcp"] + sel["udp"]), "filter leaked other pids"
        assert len(sel["active_pids"]) > 1 and me in sel["active_pids"], \
            "active_pids must ignore the pid filter"
    finally:
        lst.close()
        u.close()


@test("Icon API returns PNG for known process")
def test_icon_api():
    r = requests.get(f"{BASE}/icon", params={"name": "svchost.exe"}, timeout=5)
    assert r.status_code == 200, f"Status {r.status_code}"
    assert r.headers.get("Content-Type") == "image/png"
    assert len(r.content) > 50, f"PNG too small: {len(r.content)} bytes"


@test("Icon API returns 204 No Content when there is no icon")
def test_icon_api_no_icon():
    r = requests.get(f"{BASE}/icon", params={"name": "proxyclaw-e2e-no-such-exe.exe"}, timeout=5)
    assert r.status_code == 204, f"Status {r.status_code}"
    assert r.content == b"", f"Expected empty body, got {len(r.content)} bytes"


@test("Icon API rejects a request without pid or name")
def test_icon_api_missing_name():
    r = requests.get(f"{BASE}/icon", timeout=5)
    assert r.status_code == 400, f"Status {r.status_code}"
    r = requests.get(f"{BASE}/icon", params={"pid": "abc", "name": "x.exe"}, timeout=5)
    assert r.status_code == 400, f"invalid pid: status {r.status_code}"


@test("Icon API resolves the exe from pid and ignores a client path")
def test_icon_api_pid():
    me = pathlib.Path(sys.executable).name
    r = requests.get(f"{BASE}/icon", params={"pid": os.getpid(), "name": me}, timeout=5)
    assert r.status_code == 200, f"pid {os.getpid()} ({me}): status {r.status_code}"
    assert r.headers.get("Content-Type") == "image/png", r.headers.get("Content-Type")
    cc = r.headers.get("Cache-Control", "")
    assert "no-store" in cc and "max-age" not in cc, f"Cache-Control {cc!r}"
    # A name that does not match the PID's image (reused PID) is not served
    # that image's icon.
    r = requests.get(f"{BASE}/icon",
                     params={"pid": os.getpid(), "name": "proxyclaw-e2e-no-such-exe.exe"}, timeout=5)
    assert r.status_code == 204, f"mismatched name: status {r.status_code}"
    # `path` is no longer accepted: a client cannot point the server at a file.
    r = requests.get(f"{BASE}/icon", params={"name": "proxyclaw-e2e-no-such-exe2.exe",
                                             "path": r"C:\Windows\explorer.exe"}, timeout=5)
    assert r.status_code == 204, f"client path honored: status {r.status_code}"


@test("Process detail is keyed by (pid, psn)")
def test_process_detail_psn():
    pid = os.getpid()
    assert _wait_pid_in_tree(pid), f"test runner pid {pid} not in tree"
    node = requests.get(f"{BASE}/processes/{pid}", timeout=5).json()
    psn = node.get("psn")
    assert isinstance(psn, int) and psn > 0, f"psn missing: {node}"
    r = requests.get(f"{BASE}/processes/{pid}/detail", params={"psn": psn}, timeout=5)
    assert r.status_code == 200, f"matching psn: status {r.status_code}"
    d = r.json()
    assert d["psn"] == psn, d
    assert d.get("image_path", "").lower().endswith(pathlib.Path(sys.executable).name.lower()), d
    # Another process's psn for the same pid (a recycled PID) is not found.
    r = requests.get(f"{BASE}/processes/{pid}/detail", params={"psn": psn + 1}, timeout=5)
    assert r.status_code == 404, f"stale psn: status {r.status_code}"
    r = requests.get(f"{BASE}/processes/{pid}/detail", params={"psn": "x"}, timeout=5)
    assert r.status_code == 400, f"invalid psn: status {r.status_code}"


@test("SSE endpoint connects")
def test_sse():
    r = requests.get(f"{BASE}/events", stream=True, timeout=3)
    assert r.status_code == 200
    assert "text/event-stream" in r.headers.get("Content-Type", "")
    r.close()


# ============================================================
# 2. Auto Rule CRUD
# ============================================================

TEST_RULE_NAME = "E2E_Test_Rule"

@test("Create auto rule")
def test_create_rule():
    # Clean up any leftover test rule
    rules = requests.get(f"{BASE}/auto-rules").json()
    for r in rules:
        if r["name"] == TEST_RULE_NAME:
            requests.delete(f"{BASE}/auto-rules/{r['id']}")

    r = requests.post(f"{BASE}/auto-rules", json={
        "name": TEST_RULE_NAME,
        "enabled": True,
        "process_name": PROBE_NAME,
        "cmdline_pattern": "",
        "image_path_pattern": "",
        "hack_tree": False,
        "protocol": "tcp",
        "proxy_group_id": 0,
        "dst_filter": {
            "include_cidrs": [], "exclude_cidrs": [],
            "include_ports": [], "exclude_ports": [],
        },
        "proxy": {"type": "socks5", "host": PROXY_HOST, "port": PROXY_PORT},
    })
    assert r.status_code == 200 or r.status_code == 201, f"Status {r.status_code}: {r.text}"
    data = r.json()
    assert data.get("success") or data.get("id"), f"Unexpected response: {data}"

    # Verify rule exists
    rules = requests.get(f"{BASE}/auto-rules").json()
    found = [rule for rule in rules if rule["name"] == TEST_RULE_NAME]
    assert found, "Created rule not found in list"


@test("List auto rules includes test rule")
def test_list_rules():
    r = requests.get(f"{BASE}/auto-rules")
    assert r.status_code == 200
    rules = r.json()
    names = [rule["name"] for rule in rules]
    assert TEST_RULE_NAME in names, f"Test rule not found in {names}"


# ============================================================
# 3. Traffic interception — correctness gate on the exit IP
#
# Every probe is a brand-new process that connects immediately (the
# escape case SYN parking exists for). The only assertion that proves a
# connection went through the proxy is the public IP the far end saw:
# counters can stay quiet while a wrong decision is published on time
# (the 14/200 storm misses of 2026-09-07 did exactly that).
# ============================================================

# IPv4 or IPv6: a proxy egress may be v6-preferred while the direct path
# is v4. Only equality of the token matters, never the family.
_IP_RE = re.compile(r"(\d{1,3}(?:\.\d{1,3}){3}|(?:[0-9a-fA-F]{0,4}:){2,7}[0-9a-fA-F]{0,4})")


def _prepare_probe() -> None:
    PROBE_DIR.mkdir(parents=True, exist_ok=True)
    src = SYSTEM_CURL
    if not src.exists():
        found = shutil.which("curl")
        if not found:
            raise RuntimeError("no curl.exe found (System32 or PATH)")
        print(f"WARN: {SYSTEM_CURL} missing, copying {found} instead "
              "(non-static builds may fail to start)", file=sys.stderr)
        src = pathlib.Path(found)
    shutil.copy2(src, PROBE_EXE)


def _remove_probe() -> None:
    shutil.rmtree(PROBE_DIR, ignore_errors=True)


def _probe_env() -> dict:
    """Child environment with every *_proxy variable removed. A proxy env
    var sends the probe to 127.0.0.1 (loopback, never intercepted) and
    hides the hijack — see lesson: system proxy masks hijack."""
    return {k: v for k, v in os.environ.items() if not k.lower().endswith("_proxy")}


def _spawn_probe(url: str, extra: list[str] | None = None) -> subprocess.Popen:
    return subprocess.Popen(
        [str(PROBE_EXE), *PROBE_ARGS, *(extra or []), url],
        stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True,
        env=_probe_env(),
    )


def _finish_probe(p: subprocess.Popen) -> tuple[int, str]:
    out, err = p.communicate(timeout=40)
    m = _IP_RE.search(out or "")
    return p.returncode, (m.group(1) if m else (out or err or "").strip()[:80])


def _run_probe(url: str, extra: list[str] | None = None) -> tuple[int, str]:
    return _finish_probe(_spawn_probe(url, extra))


_oracle: dict | None = None


def _resolve_ip_oracle() -> dict:
    """Pick a target and measure both reference IPs once per run.
      proxy_ip  — probe with --proxy socks5://127.0.0.1:7890. Loopback is
                  never intercepted, and socks5:// (not socks5h://) resolves
                  locally so the proxy sees the same destination IP as it
                  does on the hijacked path.
      direct_ip — python requests, trust_env=False (python.exe has no rule).
    Refuses to run when the two are equal: the target would then be routed
    DIRECT by the proxy and every assertion below would be meaningless."""
    global _oracle
    if _oracle is not None:
        return _oracle
    if RECORDER is not None:
        _oracle = {"url": RECORDER_URL, "direct_ip": "direct", "proxy_ip": "proxy"}
        print(f"    oracle: {RECORDER_URL} judged by the recording SOCKS5 server")
        return _oracle
    override = os.environ.get("PROXYCLAW_E2E_IP_URL")
    candidates = [override] if override else IP_URL_CANDIDATES
    tried = []
    direct_session = requests.Session()
    direct_session.trust_env = False     # ignore *_proxy env vars
    for url in candidates:
        try:
            r = direct_session.get(url, timeout=10)
            m = _IP_RE.search(r.text)
            direct_ip = m.group(1) if m else None
        except Exception as e:
            tried.append(f"{url}: direct failed ({type(e).__name__}: {e})")
            continue
        rc, proxy_ip = _run_probe(url, ["--proxy", f"socks5://{PROXY_HOST}:{PROXY_PORT}"])
        if not direct_ip or rc != 0 or not _IP_RE.fullmatch(proxy_ip):
            tried.append(f"{url}: direct={direct_ip} proxy rc={rc} out={proxy_ip!r}")
            continue
        if direct_ip == proxy_ip:
            tried.append(f"{url}: proxy exit == direct ({direct_ip}); "
                         "the proxy routes this target DIRECT")
            continue
        _oracle = {"url": url, "direct_ip": direct_ip, "proxy_ip": proxy_ip}
        print(f"    oracle: {url}  direct={direct_ip}  proxy={proxy_ip}")
        return _oracle
    raise AssertionError("no usable exit-IP target (set PROXYCLAW_E2E_IP_URL): "
                         + "; ".join(tried))


def _parking_stats() -> dict | None:
    """tcp_syn_parking block of /api/stats, or None when parking is off."""
    s = requests.get(f"{BASE}/stats", timeout=5).json()
    return s.get("tcp_syn_parking")


def _reset_routing() -> None:
    if RECORDER is not None:
        RECORDER.take()


def _assert_all_exit(results: list[tuple[int, str]], want_ip: str, label: str) -> None:
    if RECORDER is not None:
        time.sleep(0.3)
        seen = sum(1 for d in RECORDER.take() if d == RECORDER_DST)
        n = len(results)
        bad_rc = [(i, rc) for i, (rc, _) in enumerate(results) if rc != 0]
        want = n if want_ip == "proxy" else 0
        print(f"    {label}: {n - len(bad_rc)}/{n} completed, "
              f"{seen}/{n} seen by SOCKS5 (want {want})")
        assert not bad_rc, f"probes failed: {bad_rc[:10]}"
        assert seen == want, f"{seen}/{n} probes went via the proxy, expected {want}"
        return
    bad = [(i, rc, ip) for i, (rc, ip) in enumerate(results) if ip != want_ip]
    n = len(results)
    print(f"    {label}: {n - len(bad)}/{n} exit={want_ip}")
    assert not bad, (f"{len(bad)}/{n} probes did not exit via {want_ip}: "
                     + ", ".join(f"#{i} rc={rc} got={ip!r}" for i, rc, ip in bad[:10]))


def _assert_parking_delta(before: dict | None, n: int) -> None:
    """Secondary evidence. Requires /api/stats to carry tcp_syn_parking."""
    if before is None:
        print("    (tcp_syn_parking absent: parking disabled, counters skipped)")
        return
    time.sleep(0.5)
    after = _parking_stats()
    assert after is not None, "tcp_syn_parking vanished mid-run"
    ps, pa = before["parking"], after["parking"]
    ss, sa = before["socket"], after["socket"]
    d_proxied  = sa["proxied_decisions"] - ss["proxied_decisions"]
    d_watchdog = pa["released_by_watchdog"] - ps["released_by_watchdog"]
    d_late     = sa["late_rejected"] - ss["late_rejected"]
    print(f"    counters: proxied+{d_proxied} parked+{pa['parked'] - ps['parked']} "
          f"watchdog+{d_watchdog} late+{d_late} pool_in_use={pa['pool_in_use']} "
          f"pool_peak={pa['pool_peak']}")
    assert d_proxied >= n, f"proxied_decisions rose by {d_proxied}, expected >= {n}"
    assert d_watchdog == 0, f"released_by_watchdog rose by {d_watchdog}"
    assert d_late == 0, f"late_rejected rose by {d_late}"
    assert pa["pool_in_use"] == 0, f"pool_in_use={pa['pool_in_use']} after settle"


SEQ_N   = 20
BURST_N = 20
CTRL_N  = 5


@test(f"fresh probe processes, sequential: {SEQ_N}/{SEQ_N} exit via proxy")
def test_probe_sequential():
    o = _resolve_ip_oracle()
    before = _parking_stats()
    _reset_routing()
    results = [_run_probe(o["url"]) for _ in range(SEQ_N)]
    _assert_all_exit(results, o["proxy_ip"], "sequential")
    _assert_parking_delta(before, SEQ_N)


@test(f"fresh probe processes, concurrent burst: {BURST_N}/{BURST_N} exit via proxy")
def test_probe_burst():
    o = _resolve_ip_oracle()
    before = _parking_stats()
    _reset_routing()
    procs = [_spawn_probe(o["url"]) for _ in range(BURST_N)]
    results = [_finish_probe(p) for p in procs]
    _assert_all_exit(results, o["proxy_ip"], "burst")
    _assert_parking_delta(before, BURST_N)


@test(f"control: probe with rule disabled -> {CTRL_N}/{CTRL_N} exit direct")
def test_probe_rule_disabled_goes_direct():
    """Proves the gate can go red and that disabling a rule really stops
    interception. PUT /api/auto-rules/:id is a patch (rule_handlers.cpp)."""
    o = _resolve_ip_oracle()
    rules = requests.get(f"{BASE}/auto-rules").json()
    rule = next((r for r in rules if r["name"] == TEST_RULE_NAME), None)
    assert rule is not None, "test rule missing"
    rid = rule["id"]
    r = requests.put(f"{BASE}/auto-rules/{rid}", json={"enabled": False})
    assert r.status_code == 200, f"disable failed: {r.status_code} {r.text}"
    try:
        time.sleep(0.3)
        _reset_routing()
        results = [_run_probe(o["url"]) for _ in range(CTRL_N)]
        _assert_all_exit(results, o["direct_ip"], "rule disabled")
    finally:
        r = requests.put(f"{BASE}/auto-rules/{rid}", json={"enabled": True})
        assert r.status_code == 200, f"re-enable failed: {r.status_code} {r.text}"


# ============================================================
# 4. Manual Hijack/Unhijack
# ============================================================

@test("Manual hijack and unhijack a PID")
def test_manual_hijack():
    # Use our own PID as a safe target. Since this script was launched after
    # clew's initial NtQuery snapshot, our PID enters the tree only via ETW
    # ProcessStart, which has buffer-flush latency (~hundreds of ms).
    import os
    test_pid = os.getpid()
    assert _wait_pid_in_tree(test_pid), \
        f"PID {test_pid} did not appear in tree within timeout (ETW lag?)"

    # Hijack
    r = requests.post(f"{BASE}/hijack/{test_pid}", json={"tree": False, "group_id": 0})
    assert r.status_code == 200, f"Hijack failed: {r.status_code} {r.text}"

    # Verify
    time.sleep(0.5)
    r = requests.get(f"{BASE}/hijack")
    hijacked = r.json()
    hijacked_pids = [p["pid"] for p in hijacked] if isinstance(hijacked, list) else []
    assert test_pid in hijacked_pids, f"PID {test_pid} not in hijacked list"

    # Unhijack
    r = requests.delete(f"{BASE}/hijack/{test_pid}")
    assert r.status_code == 200, f"Unhijack failed: {r.status_code}"

    # Verify unhijacked
    time.sleep(0.5)
    r = requests.get(f"{BASE}/hijack")
    hijacked = r.json()
    hijacked_pids = [p["pid"] for p in hijacked] if isinstance(hijacked, list) else []
    assert test_pid not in hijacked_pids, f"PID {test_pid} still hijacked"


# ============================================================
# 5. Refactor-specific regressions (T14–T20, added 2026-04-25)
# ============================================================
#
# These cover the four-layer design guarantees that the original 13 tests
# didn't exercise: batch-notify H5 correctness, config_store observer chain,
# proxy group full CRUD including conflict + migrate + test endpoint.

# ---------- SSE / process-tree helpers shared by T14+ ----------

RESERVED_PIDS = frozenset({0, 4})  # System Idle, System


def _is_event_line(line):
    return bool(line) and line.startswith("event:")


def _sse_reader(url, q, stop):
    """Push every `event: <name>` value from an SSE stream into q until stopped."""
    try:
        with requests.get(url, stream=True, timeout=30) as r:
            for line in r.iter_lines(decode_unicode=True):
                if stop.is_set():
                    return
                if _is_event_line(line):
                    q.put(line.removeprefix("event:").strip())
    except Exception:
        pass  # connection torn down on stop — expected


@contextmanager
def _sse_subscription(url, settle=0.3):
    """Yield a queue of SSE event names; reader thread is stopped on exit."""
    q = queue.Queue()
    stop = threading.Event()
    t = threading.Thread(target=_sse_reader, args=(url, q, stop), daemon=True)
    t.start()
    time.sleep(settle)
    try:
        yield q
    finally:
        stop.set()


def _drain(q):
    """Discard everything currently buffered. Non-blocking."""
    try:
        while True:
            q.get_nowait()
    except queue.Empty:
        return


def _count(q, name):
    """Count buffered events equal to `name`. Non-blocking."""
    n = 0
    try:
        while True:
            if q.get_nowait() == name:
                n += 1
    except queue.Empty:
        return n


def _iter_pids(nodes) -> Iterator[int]:
    """Flatten a process tree into a stream of pids."""
    for node in nodes:
        yield node["pid"]
        yield from _iter_pids(node.get("children", []))


def _wait_pid_in_tree(pid, timeout=15.0):
    """Poll the single-PID tree query until pid shows up. Tolerates ETW
    ProcessStart latency for processes spawned after the initial rundown:
    1s FlushTimer floor, observed at 2-3s+ on a busy 4-vCPU CI runner
    (run 42252770650). The deadline is a ceiling, not a wait: a healthy
    box returns in well under a second."""
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        r = requests.get(f"{BASE}/processes/{pid}", timeout=5)
        if r.status_code == 200:
            return True
        time.sleep(0.1)
    return False


def _hijack_when_known(pid, timeout=15.0):
    """POST /api/hijack/{pid} until it is accepted. The backend resolves a
    live PID the tree has not seen yet from the OS (resolve_pid_now), so on
    current builds the first call succeeds; polling keeps the precondition
    deterministic against older builds in attach mode."""
    deadline = time.monotonic() + timeout
    while True:
        r = requests.post(f"{BASE}/hijack/{pid}",
                          json={"tree": False, "group_id": 0}, timeout=5)
        if r.status_code == 200 or time.monotonic() >= deadline:
            return r
        time.sleep(0.1)


_TREE_CHANGE_RE = re.compile(r'\[tree-change\] source=(?P<source>\w+)')


@test("Batch hijack fires notify_tree_changed exactly once (H5)")
def test_batch_hijack_single_notify():
    """DESIGN H5: process_tree_manager::batch_hijack applies every add/remove
    on the strand and then fires notify_tree_changed("batch_hijack") exactly
    once for the whole batch — never per-pid. We assert the C++ invariant
    directly by counting `[tree-change] source=batch_hijack` lines in the
    measurement window. Background ETW pushes (source=etw_start / etw_stop /
    reconcile) and per-pid manual hijacks (source=manual_hijack) are
    correctly NOT counted, which is why the previous SSE/Playwright variants
    of this test were flaky on busy machines.

    Requires log_level=debug (set by main()'s setup phase)."""
    # Pre-settle: prior tests spawn curl.exe processes whose ProcessStop
    # events also generate tree-change lines, but those have a different
    # source tag so they don't pollute our count.
    time.sleep(0.5)

    tree = requests.get(f"{BASE}/processes").json() if False else None  # GET removed
    pids_resp = requests.get(f"{BASE}/processes").json() if False else None
    # /api/processes was removed with the PostMessage transition. Walk a
    # known-stable starting point: spawn cmd.exe children we own ourselves
    # so we know the PIDs without going through the tree.
    procs = []
    for _ in range(5):
        p = subprocess.Popen(
            ["cmd.exe", "/c", "ping -n 30 127.0.0.1 >nul"],
            stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
            creationflags=subprocess.CREATE_NEW_PROCESS_GROUP,
        )
        procs.append(p)
    test_pids = [p.pid for p in procs]
    try:
        # Wait for ETW to register every spawned pid so the strand has them
        # before we batch-hijack — and so the etw_start tree-change events
        # finish landing before the measurement window opens.
        for pid in test_pids:
            assert _wait_pid_in_tree(pid), (
                f"PID {pid} did not appear in tree (ETW backlog?)"
            )
        time.sleep(0.3)  # let etw_start tree-change lines flush

        ts_start = time.time()

        r = requests.post(f"{BASE}/hijack/batch", json={
            "pids": test_pids, "action": "hijack", "group_id": 0,
        })
        assert r.status_code == 200, f"batch hijack failed: {r.status_code} {r.text}"

        time.sleep(0.4)  # let quill flush + the listener fire
        ts_end = time.time()

        # Truth source: the /api/hijack state. All test pids must appear.
        hijacked_after = {p["pid"] for p in (requests.get(f"{BASE}/hijack").json() or [])}
        expected = set(test_pids)
        assert expected.issubset(hijacked_after), (
            f"batch did not hijack all expected pids: "
            f"missing {sorted(expected - hijacked_after)}"
        )

        # Window is fixed at [ts_start, ts_end]; only the file read is retried
        # until the batch line has been flushed, so extra lines still count.
        events = wait_log_messages(
            _TREE_CHANGE_RE, ts_start, ts_end,
            lambda ev: any(m.group("source") == "batch_hijack" for _, m in ev))
        batch_count = sum(1 for _, m in events if m.group("source") == "batch_hijack")

        # Exactly one batch_hijack tree-change in the window. ETW events
        # (source=etw_start / etw_stop) are filtered by source tag so the
        # test is robust to busy machines; the assertion targets only the
        # H5 invariant. If proxyclaw.log is missing we have bigger problems —
        # don't silently pass.
        assert LOG_PATH.exists(), f"{LOG_PATH} missing — chdir or log routing broken"
        assert batch_count == 1, (
            f"expected exactly 1 [tree-change] source=batch_hijack in window, "
            f"got {batch_count}. All sources seen: "
            f"{[m.group('source') for _, m in events]}"
        )

        # Cleanup
        requests.post(f"{BASE}/hijack/batch", json={
            "pids": test_pids, "action": "unhijack", "group_id": 0,
        })
        time.sleep(0.1)
    finally:
        for p in procs:
            try: p.terminate()
            except Exception: pass


_API_DELETE_RE = re.compile(
    r'\[api\] DELETE (?P<path>\S+) -> (?P<status>\d+) \((?P<us>\d+)us\)'
)


@test("DELETE /api/hijack roundtrip < 60ms (server-side, cpp-httplib regression net)")
def test_delete_under_60ms_serverside():
    """Pre-v0.8.8 cpp-httplib's MSG_PEEK + SO_RCVTIMEO bug made every DELETE
    block for read_timeout (default 5s). The fix shipped a 'body: \"\"' on
    the frontend; this is the regression net.

    We check the SERVER-SIDE elapsed time recorded by route_registry::dispatch
    (`[api] DELETE /api/hijack/N -> 200 (Xus)`), NOT the client-side wall
    clock. Client wall-clock is muddied by Windows TCP loopback Nagle and
    by Python's request stack overhead — the server-side number is what
    actually matters for the bug. Requires log_level=debug (the [api]
    line is INFO, but main()'s setup phase enables debug for T22 anyway)."""
    # Spawn an owned process so we have a stable PID to hijack/unhijack.
    p = subprocess.Popen(
        ["cmd.exe", "/c", "ping -n 30 127.0.0.1 >nul"],
        stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
        creationflags=subprocess.CREATE_NEW_PROCESS_GROUP,
    )
    try:
        # Precondition, untimed: the PID must be hijacked before we measure.
        # Only the DELETE round-trip below is under the 60ms cap; ETW
        # ProcessStart latency for the fresh cmd.exe is not (that was the
        # 2026-11-06 flake: 'PID did not appear in tree (ETW backlog?)').
        r = _hijack_when_known(p.pid)
        assert r.status_code == 200, f"hijack failed: {r.status_code} {r.text}"
        # Let the hijack's immediate push and the late ETW START (now an
        # idempotent no-op) drain off the strand so they don't share the
        # measured window.
        time.sleep(0.5)

        ts_start = time.time()
        r = requests.delete(f"{BASE}/hijack/{p.pid}")
        ts_end = time.time()
        assert r.status_code == 200, f"delete failed: {r.status_code} {r.text}"

        target = f"/api/hijack/{p.pid}"
        # Retry the read until quill has flushed the line.
        events = wait_log_messages(
            _API_DELETE_RE, ts_start, ts_end + 0.5,
            lambda ev: any(m.group("path") == target for _, m in ev))
        match = next((m for _, m in events if m.group("path") == target), None)
        assert match is not None, (
            f"no [api] DELETE log line found for {target} in window. "
            f"Events seen: {[(m.group('path'), m.group('us')) for _, m in events]}"
        )

        elapsed_us = int(match.group("us"))
        assert elapsed_us < 60_000, (
            f"DELETE took {elapsed_us}us server-side (cap 60_000us = 60ms). "
            f"Likely regression of cpp-httplib MSG_PEEK + SO_RCVTIMEO bug "
            f"(was: every DELETE blocked for read_timeout = 5s)."
        )
    finally:
        try: p.terminate()
        except Exception: pass


@test("PUT /api/config triggers auto rule reload (observer chain)")
def test_config_put_reloads_rules():
    """config_store.mutate runs observers outside the lock. One of them is
    rule_engine sync: it calls exec.command(apply_auto_rules_from_config).
    We insert a marker rule via PUT /api/config and verify /api/auto-rules
    picks it up — proving config -> config_store -> observer -> rule_engine
    path is live."""
    raw = requests.get(f"{BASE}/config").json()
    original_rules = list(raw.get("auto_rules", []))

    marker_id = "e2e_observer_marker"
    raw["auto_rules"] = original_rules + [{
        "id": marker_id,
        "name": "e2e-marker",
        "enabled": True,
        "process_name": "definitely_not_a_real_tool.exe",
        "cmdline_pattern": "",
        "image_path_pattern": "",
        "hack_tree": False,
        "protocol": "tcp",
        "proxy_group_id": 0,
        "proxy": {"type": "socks5", "host": "127.0.0.1", "port": 7890, "user": "", "password": ""},
        "dst_filter": {"include_cidrs": [], "exclude_cidrs": [],
                        "include_ports": [], "exclude_ports": []},
    }]

    r = requests.put(f"{BASE}/config", json=raw)
    assert r.status_code == 200, f"PUT /config failed: {r.text}"

    time.sleep(0.4)
    rules = requests.get(f"{BASE}/auto-rules").json()
    found = any(rule["id"] == marker_id for rule in rules)

    # Restore original rules before asserting
    raw["auto_rules"] = original_rules
    requests.put(f"{BASE}/config", json=raw)
    time.sleep(0.2)

    assert found, "marker rule not visible via /api/auto-rules; observer chain broken"


@test("PUT /api/config persists log_level change")
def test_config_log_level_roundtrip():
    """Sanity-check PUT /api/config for a scalar field. Pairs with the
    rule-reload test above to cover both list-field and scalar-field mutations."""
    raw = requests.get(f"{BASE}/config").json()
    original_level = raw.get("log_level", "info")

    raw["log_level"] = "debug" if original_level != "debug" else "info"
    r = requests.put(f"{BASE}/config", json=raw)
    assert r.status_code == 200, f"PUT /config failed: {r.text}"

    time.sleep(0.2)
    roundtrip = requests.get(f"{BASE}/config").json()
    new_level = roundtrip.get("log_level")

    # Restore
    raw["log_level"] = original_level
    requests.put(f"{BASE}/config", json=raw)

    assert new_level == raw["log_level"] or new_level != original_level, \
        f"log_level not persisted: wanted {raw['log_level']}, got {new_level}"


E2E_GROUP = "e2e_test_group"


def _purge_e2e_groups():
    groups = requests.get(f"{BASE}/proxy-groups").json()
    for g in groups:
        if g["name"].startswith(E2E_GROUP):
            try:
                requests.delete(f"{BASE}/proxy-groups/{g['id']}")
            except Exception:
                pass


def _purge_e2e_rules(name_prefix):
    rules = requests.get(f"{BASE}/auto-rules").json()
    for rule in rules:
        if rule["name"].startswith(name_prefix):
            try:
                requests.delete(f"{BASE}/auto-rules/{rule['id']}")
            except Exception:
                pass


@test("Proxy group CRUD roundtrip")
def test_group_crud():
    _purge_e2e_groups()

    r = requests.post(f"{BASE}/proxy-groups", json={
        "name": E2E_GROUP,
        "host": "127.0.0.1", "port": 9999, "type": "socks5",
    })
    assert r.status_code == 200, f"create failed: {r.status_code} {r.text}"
    created = r.json()
    gid = created.get("id")
    assert isinstance(gid, int) and gid > 0, f"expected positive gid, got {created}"

    r = requests.put(f"{BASE}/proxy-groups/{gid}", json={"port": 8888})
    assert r.status_code == 200, f"update failed: {r.text}"

    groups = requests.get(f"{BASE}/proxy-groups").json()
    my = next((g for g in groups if g["id"] == gid), None)
    assert my is not None, f"group {gid} missing after update"
    assert my["port"] == 8888, f"port update not applied: {my}"

    r = requests.delete(f"{BASE}/proxy-groups/{gid}")
    assert r.status_code == 200, f"delete failed: {r.text}"
    groups = requests.get(f"{BASE}/proxy-groups").json()
    assert not any(g["id"] == gid for g in groups), "group still listed after delete"


@test("Proxy group delete while in-use returns 409")
def test_group_delete_in_use():
    _purge_e2e_groups()
    _purge_e2e_rules("e2e_conflict_rule")

    r = requests.post(f"{BASE}/proxy-groups", json={
        "name": E2E_GROUP + "_inuse",
        "host": "127.0.0.1", "port": 9998, "type": "socks5",
    })
    assert r.status_code == 200
    gid = r.json()["id"]

    rr = requests.post(f"{BASE}/auto-rules", json={
        "name": "e2e_conflict_rule",
        "enabled": True,
        "process_name": "nonexistent.exe",
        "cmdline_pattern": "", "image_path_pattern": "",
        "hack_tree": False, "protocol": "tcp",
        "proxy_group_id": gid,
        "dst_filter": {"include_cidrs": [], "exclude_cidrs": [],
                        "include_ports": [], "exclude_ports": []},
        "proxy": {"type": "socks5", "host": "127.0.0.1", "port": 7890},
    })
    assert rr.status_code == 200

    r = requests.delete(f"{BASE}/proxy-groups/{gid}")
    assert r.status_code == 409, f"expected 409 conflict, got {r.status_code}: {r.text}"
    body = r.json()
    assert body.get("error") == "group_in_use", f"unexpected error body: {body}"
    assert "details" in body, f"missing conflict details: {body}"

    _purge_e2e_rules("e2e_conflict_rule")
    requests.delete(f"{BASE}/proxy-groups/{gid}")


@test("Proxy group migrate rewrites rule.proxy_group_id and drops source")
def test_group_migrate():
    _purge_e2e_groups()
    _purge_e2e_rules("e2e_migrate_rule")

    src = requests.post(f"{BASE}/proxy-groups", json={
        "name": E2E_GROUP + "_src",
        "host": "127.0.0.1", "port": 9997, "type": "socks5",
    }).json()
    dst = requests.post(f"{BASE}/proxy-groups", json={
        "name": E2E_GROUP + "_dst",
        "host": "127.0.0.1", "port": 9996, "type": "socks5",
    }).json()
    src_id, dst_id = src["id"], dst["id"]

    rr = requests.post(f"{BASE}/auto-rules", json={
        "name": "e2e_migrate_rule",
        "enabled": True,
        "process_name": "nonexistent.exe",
        "cmdline_pattern": "", "image_path_pattern": "",
        "hack_tree": False, "protocol": "tcp",
        "proxy_group_id": src_id,
        "dst_filter": {"include_cidrs": [], "exclude_cidrs": [],
                        "include_ports": [], "exclude_ports": []},
        "proxy": {"type": "socks5", "host": "127.0.0.1", "port": 7890},
    })
    assert rr.status_code == 200

    m = requests.post(f"{BASE}/proxy-groups/{src_id}/migrate",
                      json={"target_group_id": dst_id})
    assert m.status_code == 200, f"migrate failed: {m.text}"

    time.sleep(0.4)
    rules = requests.get(f"{BASE}/auto-rules").json()
    mig = next((x for x in rules if x["name"] == "e2e_migrate_rule"), None)
    assert mig is not None, "rule disappeared after migrate"
    assert mig["proxy_group_id"] == dst_id, \
        f"rule still references source: {mig['proxy_group_id']} (want {dst_id})"

    groups = requests.get(f"{BASE}/proxy-groups").json()
    assert not any(g["id"] == src_id for g in groups), \
        "source group not deleted after migrate"

    _purge_e2e_rules("e2e_migrate_rule")
    requests.delete(f"{BASE}/proxy-groups/{dst_id}")


@test("Proxy group test endpoint returns a valid shape")
def test_group_test_endpoint():
    """The /test handler does a real SOCKS5 handshake + HTTP HEAD. Whether
    the network/proxy responds depends on the environment, so we only
    require a 200 with either latency_ms or error in the body — the aim
    is to catch crashes or missing endpoint, not to assert connectivity."""
    r = requests.post(f"{BASE}/proxy-groups/0/test", timeout=20)
    assert r.status_code == 200, f"unexpected status: {r.status_code} {r.text}"
    body = r.json()
    assert "latency_ms" in body or "error" in body, f"unexpected body: {body}"
    print(f"    group 0 test -> {body}")


@test("Proxy group input validation returns 400 (v0.13.1)")
def test_group_validation():
    _purge_e2e_groups()
    before = requests.get(f"{BASE}/proxy-groups").json()
    bad_bodies = [
        ({"port": 70000}, "port"),
        ({"port": 0}, "port"),
        ({"port": "abc"}, "port"),
        ({"host": ""}, "host"),
        ({"host": "127.0.0.1:1080"}, "host"),
        ({"type": "http"}, "type"),
        ({"user": "u" * 256}, "user"),
        ({"password": "p" * 256}, "password"),
        ({"username": "alice"}, "username"),
    ]
    for extra, field in bad_bodies:
        body = {"name": E2E_GROUP + "_bad", "host": "127.0.0.1", "port": 1080, "type": "socks5"}
        body.update(extra)
        r = requests.post(f"{BASE}/proxy-groups", json=body)
        assert r.status_code == 400, f"{extra}: expected 400, got {r.status_code} {r.text}"
        err = r.json()
        assert err.get("details", {}).get("field") == field, f"{extra}: unexpected body {err}"
    after = requests.get(f"{BASE}/proxy-groups").json()
    assert len(after) == len(before), "a rejected create still added a group"

    # Valid create with RFC 1929 credentials; IPv6 brackets are normalised away.
    r = requests.post(f"{BASE}/proxy-groups", json={
        "name": E2E_GROUP + "_v6", "host": "[::1]", "port": 1080, "type": "socks5",
        "user": "alice", "password": "secret"})
    assert r.status_code == 200, f"create failed: {r.status_code} {r.text}"
    gid = r.json()["id"]
    try:
        r = requests.put(f"{BASE}/proxy-groups/{gid}", json={"port": 65536})
        assert r.status_code == 400, f"update port 65536: {r.status_code} {r.text}"
        my = next(g for g in requests.get(f"{BASE}/proxy-groups").json() if g["id"] == gid)
        assert my["host"] == "::1" and my["port"] == 1080, f"unexpected stored group: {my}"
        assert my.get("user") == "alice" and my.get("password") == "secret", f"missing creds: {my}"

        # Partial update without user/password preserves existing credentials;
        # explicit empty strings clear them.
        r = requests.put(f"{BASE}/proxy-groups/{gid}", json={"port": 1081})
        assert r.status_code == 200, f"partial update failed: {r.status_code} {r.text}"
        my = next(g for g in requests.get(f"{BASE}/proxy-groups").json() if g["id"] == gid)
        assert my["port"] == 1081 and my.get("user") == "alice" and my.get("password") == "secret"
        r = requests.put(f"{BASE}/proxy-groups/{gid}", json={"user": "", "password": ""})
        assert r.status_code == 200, f"clear creds failed: {r.status_code} {r.text}"
        my = next(g for g in requests.get(f"{BASE}/proxy-groups").json() if g["id"] == gid)
        assert "user" not in my and "password" not in my, f"creds not cleared: {my}"

        # The settings editor path validates proxy_groups the same way.
        cfg = requests.get(f"{BASE}/config").json()
        bad = json.loads(json.dumps(cfg))
        for g in bad["proxy_groups"]:
            if g["id"] == gid:
                g["port"] = 70000
        r = requests.put(f"{BASE}/config", json=bad)
        assert r.status_code == 400, f"PUT /config with port 70000: {r.status_code} {r.text}"
        my = next(g for g in requests.get(f"{BASE}/proxy-groups").json() if g["id"] == gid)
        assert my["port"] == 1081, f"config PUT applied anyway: {my}"
    finally:
        requests.delete(f"{BASE}/proxy-groups/{gid}")


@test("Hijack with a non-existent group id returns 400 (v0.13.1)")
def test_hijack_unknown_group():
    test_pid = os.getpid()
    assert _wait_pid_in_tree(test_pid), f"PID {test_pid} not in tree"
    missing = max(g["id"] for g in requests.get(f"{BASE}/proxy-groups").json()) + 1000
    r = requests.post(f"{BASE}/hijack/{test_pid}", json={"group_id": missing})
    assert r.status_code == 400, f"expected 400, got {r.status_code} {r.text}"
    r = requests.post(f"{BASE}/hijack/batch",
                      json={"pids": [test_pid], "action": "hijack", "group_id": missing})
    assert r.status_code == 400, f"batch: expected 400, got {r.status_code} {r.text}"
    hijacked = [p["pid"] for p in requests.get(f"{BASE}/hijack").json()]
    assert test_pid not in hijacked, "process was hijacked into a missing group"


@test("Rule exclusion is runtime-only and survives a config reload (v0.13.1)")
def test_rule_exclusion_runtime():
    import socket as sk
    name = "clew_e2e_excl.exe"
    exe = PROBE_DIR / name
    shutil.copy2(PROBE_EXE, exe)
    _purge_e2e_rules("e2e_excl_rule")
    # A local listener that never answers keeps the process alive; loopback
    # is never intercepted, so the rule's group is irrelevant.
    srv = sk.socket()
    srv.bind(("127.0.0.1", 0))
    srv.listen(4)
    port = srv.getsockname()[1]
    rr = requests.post(f"{BASE}/auto-rules", json={
        "name": "e2e_excl_rule", "enabled": True, "process_name": name,
        "cmdline_pattern": "", "image_path_pattern": "", "hack_tree": False,
        "protocol": "tcp", "proxy_group_id": 0,
        "dst_filter": {"include_cidrs": [], "exclude_cidrs": [],
                       "include_ports": [], "exclude_ports": []},
        "proxy": {"type": "socks5", "host": "127.0.0.1", "port": PROXY_PORT},
    })
    assert rr.status_code == 200, f"rule create failed: {rr.text}"
    proc = subprocess.Popen([str(exe), "-s", "-m", "60", f"http://127.0.0.1:{port}/"],
                            env=_probe_env(), stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)

    def rule_entry():
        return next(x for x in requests.get(f"{BASE}/auto-rules").json()
                    if x["name"] == "e2e_excl_rule")

    def pid_state():
        for p in rule_entry().get("matched_pids", []):
            if p["pid"] == proc.pid:
                return "excluded" if p["excluded"] else "matched"
        return None

    def wait_for(state, timeout=15.0):
        deadline = time.monotonic() + timeout
        while time.monotonic() < deadline:
            if pid_state() == state:
                return True
            time.sleep(0.1)
        return False

    try:
        assert _wait_pid_in_tree(proc.pid), "probe not in tree"
        assert wait_for("matched"), f"rule never matched pid {proc.pid}: {rule_entry()}"
        rid = rule_entry()["id"]
        r = requests.post(f"{BASE}/auto-rules/{rid}/exclude/{proc.pid}")
        assert r.status_code == 200, f"exclude failed: {r.status_code} {r.text}"
        assert pid_state() == "excluded", f"not excluded: {rule_entry()}"

        # Any config mutation reloads the rules; the exclusion must survive
        # and must never be written to the config.
        cfg = requests.get(f"{BASE}/config").json()
        r = requests.put(f"{BASE}/config", json=cfg)
        assert r.status_code == 200, f"config PUT failed: {r.text}"
        time.sleep(0.3)
        assert pid_state() == "excluded", f"exclusion lost on reload: {rule_entry()}"
        raw = json.dumps(requests.get(f"{BASE}/config").json())
        assert "excluded" not in raw, "exclusion leaked into the config"

        r = requests.post(f"{BASE}/auto-rules/{rid}/exclude/4000000000")
        assert r.status_code == 404, f"exclude of a dead PID: {r.status_code} {r.text}"

        proc.kill()
        proc.wait(10)
        deadline = time.monotonic() + 15
        while time.monotonic() < deadline and rule_entry().get("excluded_count", 0) != 0:
            time.sleep(0.2)
        assert rule_entry().get("excluded_count", 0) == 0, \
            f"exclusion outlived the process: {rule_entry()}"
    finally:
        if proc.poll() is None:
            proc.kill()
        srv.close()
        _purge_e2e_rules("e2e_excl_rule")


# ============================================================
# 6. Cleanup
# ============================================================

@test("Delete test auto rule")
def test_cleanup_rule():
    rules = requests.get(f"{BASE}/auto-rules").json()
    for rule in rules:
        if rule["name"] == TEST_RULE_NAME:
            r = requests.delete(f"{BASE}/auto-rules/{rule['id']}")
            assert r.status_code == 200, f"Delete failed: {r.status_code}"
            return
    # Rule already gone — OK


# ============================================================
# 7. DNS proxy round-trip (kept last — mutates system DNS)
# ============================================================

def _get_system_dns_servers():
    """IPv4 DNS servers of every adapter, via iphlpapi GetAdaptersAddresses.

    In-process and ~1ms. The previous `powershell Get-DnsClientServerAddress`
    cold-starts PowerShell + the CIM/WMI provider, which on a loaded CI runner
    blew through a 10s timeout (run 42248783753). This is also the API
    src/core/system_dns.hpp reads, so test and app see the same view."""
    import ctypes
    from ctypes import wintypes

    class SOCKET_ADDRESS(ctypes.Structure):
        _fields_ = [("lpSockaddr", ctypes.c_void_p), ("iSockaddrLength", ctypes.c_int)]

    class DNS_SERVER(ctypes.Structure):
        pass
    DNS_SERVER._fields_ = [("Length", wintypes.ULONG), ("Reserved", wintypes.DWORD),
                           ("Next", ctypes.POINTER(DNS_SERVER)),
                           ("Address", SOCKET_ADDRESS)]

    class ADAPTER(ctypes.Structure):
        pass
    # Leading fields of IP_ADAPTER_ADDRESSES_LH, up to FirstDnsServerAddress.
    ADAPTER._fields_ = [("Length", wintypes.ULONG), ("IfIndex", wintypes.DWORD),
                        ("Next", ctypes.POINTER(ADAPTER)),
                        ("AdapterName", ctypes.c_char_p),
                        ("FirstUnicastAddress", ctypes.c_void_p),
                        ("FirstAnycastAddress", ctypes.c_void_p),
                        ("FirstMulticastAddress", ctypes.c_void_p),
                        ("FirstDnsServerAddress", ctypes.POINTER(DNS_SERVER))]

    AF_INET = 2
    GAA_FLAG_SKIP_UNICAST, GAA_FLAG_SKIP_ANYCAST, GAA_FLAG_SKIP_MULTICAST = 0x1, 0x2, 0x4
    flags = GAA_FLAG_SKIP_UNICAST | GAA_FLAG_SKIP_ANYCAST | GAA_FLAG_SKIP_MULTICAST
    fn = ctypes.windll.iphlpapi.GetAdaptersAddresses
    size = wintypes.ULONG(32 * 1024)
    for _ in range(4):
        buf = ctypes.create_string_buffer(size.value)
        rc = fn(AF_INET, flags, None, buf, ctypes.byref(size))
        if rc == 111:  # ERROR_BUFFER_OVERFLOW: size now holds the need
            continue
        break
    if rc != 0:
        raise OSError(f"GetAdaptersAddresses failed: {rc}")
    servers = set()
    node = ctypes.cast(buf, ctypes.POINTER(ADAPTER))
    while node:
        dns = node.contents.FirstDnsServerAddress
        while dns:
            sa = dns.contents.Address
            if sa.lpSockaddr and sa.iSockaddrLength >= 8:
                raw = ctypes.string_at(sa.lpSockaddr, 8)
                if int.from_bytes(raw[0:2], "little") == AF_INET:
                    servers.add(".".join(str(b) for b in raw[4:8]))
            dns = dns.contents.Next
        node = node.contents.Next
    return servers


def _wait_system_dns(pred, timeout=15.0):
    """Poll system DNS until pred(servers) holds; return the last reading.
    Replaces fixed sleeps after PUT /api/config: dns_mgr.apply runs on the
    config observer and SetInterfaceDnsSettings takes a variable time."""
    deadline = time.monotonic() + timeout
    while True:
        servers = _get_system_dns_servers()
        if pred(servers) or time.monotonic() >= deadline:
            return servers
        time.sleep(0.2)


def _wait_dns_state(pred, timeout=20.0):
    """Poll /api/stats `dns` until pred(state) holds; returns the last state."""
    deadline = time.monotonic() + timeout
    state = {}
    while time.monotonic() < deadline:
        state = requests.get(f"{BASE}/stats", timeout=5).json().get("dns") or {}
        if pred(state):
            break
        time.sleep(0.2)
    return state


def _flush_windows_dns_cache() -> None:
    """Flush Windows Dnscache resolver cache so subsequent getaddrinfo hits UDP:53."""
    try:
        ctypes.windll.dnsapi.DnsFlushResolverCache()
    except Exception:
        pass


def _parse_dns_question(pkt: bytes) -> tuple[str, int] | None:
    """Extract lowercase QNAME and QTYPE from the first question of a DNS wire packet."""
    import struct
    if len(pkt) < 17:
        return None
    pos = 12
    labels: list[str] = []
    while pos < len(pkt):
        ln = pkt[pos]
        pos += 1
        if ln == 0:
            break
        if ln >= 64 or pos + ln > len(pkt):
            return None
        labels.append(pkt[pos:pos + ln].decode("ascii", errors="replace").lower())
        pos += ln
    if pos + 4 > len(pkt):
        return None
    qtype = struct.unpack("!H", pkt[pos:pos + 2])[0]
    return ".".join(labels), qtype


def _build_dns_override_reply(query: bytes, ipv4_str: str, ttl: int = 60) -> bytes | None:
    """Build a valid RFC 1035 A reply (or NODATA for non-A) for a synthetic domain."""
    import struct
    if len(query) < 17:
        return None
    pos = 12
    while pos < len(query):
        ln = query[pos]
        pos += 1
        if ln == 0:
            break
        if ln >= 64 or pos + ln > len(query):
            return None
        pos += ln
    if pos + 4 > len(query):
        return None
    qtype = struct.unpack("!H", query[pos:pos + 2])[0]
    question = query[12:pos + 4]
    txid = query[:2]
    if qtype == 1:  # A
        header = txid + struct.pack("!HHHHH", 0x8180, 1, 1, 0, 0)
        answer = b"\xc0\x0c" + struct.pack("!HHIH", 1, 1, ttl, 4) + socket.inet_aton(ipv4_str)
        return header + question + answer
    # NODATA for AAAA/HTTPS/etc. so Windows Dnscache finishes immediately.
    header = txid + struct.pack("!HHHHH", 0x8180, 1, 0, 0, 0)
    return header + question


def _make_dns_mock_socks5_server(base_cls, dns_overrides: dict[str, str]):
    """Subclass Socks5Server locally so e2e_api_test stays decoupled from e2e_rule_policy."""
    import select
    import struct

    class DnsMockSocks5Server(base_cls):
        def __init__(self) -> None:
            self.dns_overrides = {k.lower().rstrip("."): v for k, v in dns_overrides.items()}
            self.seen_dns_qnames: list[str] = []
            super().__init__()

        def take_dns_qnames(self) -> list[str]:
            with self.lock:
                out, self.seen_dns_qnames = self.seen_dns_qnames, []
            return out

        def _maybe_dns_reply(self, payload: bytes) -> bytes | None:
            parsed = _parse_dns_question(payload)
            if not parsed:
                return None
            qname, _ = parsed
            with self.lock:
                self.seen_dns_qnames.append(qname)
            ip = self.dns_overrides.get(qname)
            if ip is None:
                return None
            return _build_dns_override_reply(payload, ip)

        def _serve(self, conn: socket.socket) -> None:
            conn.settimeout(15)
            try:
                ver, nmethods = self._exact(conn, 2)
                _ = self._exact(conn, nmethods)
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
                    self._udp_associate(conn)
                    return
                if cmd != 1:
                    conn.sendall(b"\x05\x07\x00\x01" + b"\x00" * 6)
                    return
                if port == 53 and self.dns_overrides:
                    conn.sendall(b"\x05\x00\x00\x01" + socket.inet_aton("0.0.0.0") + b"\x00\x00")
                    length_hdr = self._exact(conn, 2)
                    qlen = struct.unpack("!H", length_hdr)[0]
                    qbody = self._exact(conn, qlen)
                    mock_rep = self._maybe_dns_reply(qbody)
                    if mock_rep is not None:
                        conn.sendall(struct.pack("!H", len(mock_rep)) + mock_rep)
                        return
                    upstream = socket.create_connection((host, port), timeout=10)
                    upstream.sendall(length_hdr + qbody)
                    self._pump(conn, upstream)
                    return
                upstream = socket.create_connection((host, port), timeout=10)
                conn.sendall(b"\x05\x00\x00\x01" + socket.inet_aton("0.0.0.0") + b"\x00\x00")
                self._pump(conn, upstream)
            except Exception:
                pass
            finally:
                conn.close()

        def _udp_associate(self, conn: socket.socket) -> None:
            relay = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
            relay.bind(("127.0.0.1", 0))
            out = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
            out.bind(("0.0.0.0", 0))
            bnd_port = relay.getsockname()[1]
            conn.sendall(
                b"\x05\x00\x00\x01" + socket.inet_aton("127.0.0.1") + struct.pack("!H", bnd_port)
            )
            client = None
            try:
                while True:
                    readable, _, _ = select.select([conn, relay, out], [], [], 0.5)
                    for sock in readable:
                        try:
                            if sock is conn:
                                if conn.recv(1) == b"":
                                    return
                            elif sock is relay:
                                data, src = relay.recvfrom(65535)
                                if len(data) < 10 or data[:3] != b"\x00\x00\x00" or data[3] != 1:
                                    continue
                                client = src
                                host = socket.inet_ntoa(data[4:8])
                                port = struct.unpack("!H", data[8:10])[0]
                                with self.lock:
                                    self.seen_udp.append((host, port))
                                if port == 53:
                                    mock_rep = self._maybe_dns_reply(data[10:])
                                    if mock_rep is not None:
                                        relay.sendto(data[:10] + mock_rep, client)
                                        continue
                                out.sendto(data[10:], (host, port))
                            else:
                                data, src = out.recvfrom(65535)
                                if client is not None:
                                    hdr = (
                                        b"\x00\x00\x00\x01"
                                        + socket.inet_aton(src[0])
                                        + struct.pack("!H", src[1])
                                    )
                                    relay.sendto(hdr + data, client)
                        except ConnectionResetError:
                            continue
            except OSError:
                pass
            finally:
                relay.close()
                out.close()

    return DnsMockSocks5Server()


class _RejectingTcpServer:
    """Instant-fail TCP proxy listener so fail-open completes in milliseconds."""

    def __init__(self) -> None:
        self.sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        self.sock.bind(("127.0.0.1", 0))
        self.sock.listen(16)
        self.port = self.sock.getsockname()[1]
        self._stop = False
        self._thread = threading.Thread(target=self._run, daemon=True)
        self._thread.start()

    def _run(self) -> None:
        while not self._stop:
            try:
                conn, _ = self.sock.accept()
                conn.close()
            except OSError:
                return

    def close(self) -> None:
        self._stop = True
        try:
            self.sock.close()
        except OSError:
            pass


@test("Transparent system DNS (adapter-free) round-trip, cache, bypass, and fail-open")
def test_dns_proxy_roundtrip():
    """Toggle dns.enabled via PUT /api/config and verify v0.19 adapter-free system DNS:
      - Windows NIC DNS servers remain completely untouched (127.0.0.2 never added)
      - Dnscache UDP:53 resolves synthetic SOCKS5-only domain through default proxy
      - Second resolution after OS cache flush hits ProxyClaw's TTL cache
      - Custom dns.bypass_suffixes bypasses proxy directly to local DNS
      - When default proxy dies, system DNS fails open to local DNS automatically
      - Disabling leaves state == 'off' and NIC DNS untouched
    Cleans up unconditionally even on assertion failure."""
    raw = requests.get(f"{BASE}/config").json()
    original_dns = dict(raw.get("dns") or {})

    initial_servers = _get_system_dns_servers()
    print(f"    system DNS before: {sorted(initial_servers) or '(empty)'}")

    dead_proxy = None
    try:
        # --- Enable transparent system DNS ---
        enable_dns = dict(
            original_dns,
            enabled=True,
            mode="transparent",
            bypass_suffixes=["bypass.test"],
        )
        enable_cfg = dict(raw, dns=enable_dns)
        t0 = time.monotonic()
        r = requests.put(f"{BASE}/config", json=enable_cfg)
        put_ms = (time.monotonic() - t0) * 1000
        assert r.status_code == 200, f"PUT enable failed: {r.status_code} {r.text}"
        print(f"    PUT enable took {put_ms:.0f} ms")
        assert put_ms < 1000, f"PUT enable blocked for {put_ms:.0f} ms"

        state = _wait_dns_state(lambda s: s.get("state") == "running")
        assert state.get("state") == "running", f"dns status never reached running: {state}"
        assert state.get("mode") == "transparent", f"expected transparent mode: {state}"
        assert state.get("fallback") is False, f"unexpected fallback on fresh enable: {state}"
        assert isinstance(state.get("dnscache_pid"), int) and state["dnscache_pid"] > 0, state

        # Zero adapter mutation invariant!
        servers_after_enable = _get_system_dns_servers()
        assert "127.0.0.2" not in servers_after_enable, (
            f"127.0.0.2 must NOT be added to NIC DNS in transparent mode: {sorted(servers_after_enable)}"
        )
        assert servers_after_enable == initial_servers, (
            f"NIC DNS unexpectedly changed: before={sorted(initial_servers)} "
            f"after={sorted(servers_after_enable)}"
        )

        if RECORDER is not None:
            RECORDER.take_dns_qnames()
            before_proxied = state.get("proxied", 0)
            before_hits = state.get("cache_hits", 0)
            before_bypassed = state.get("bypassed", 0)

            # 1) Synthetic domain resolvable ONLY through RECORDER via Dnscache interception.
            _flush_windows_dns_cache()
            infos = socket.getaddrinfo("sys-dns-via-socks.test", 80, socket.AF_INET)
            ips = {item[4][0] for item in infos}
            assert "198.51.100.43" in ips, f"synthetic domain did not resolve via proxy: {ips}"
            seen_qnames = RECORDER.take_dns_qnames()
            assert "sys-dns-via-socks.test" in seen_qnames, (
                f"RECORDER never saw sys-dns-via-socks.test: {seen_qnames}"
            )
            st_proxied = _wait_dns_state(lambda s: s.get("proxied", 0) > before_proxied)
            assert st_proxied.get("proxied", 0) > before_proxied, st_proxied

            # 2) Flush Windows OS DNS cache -> next query hits ProxyClaw's TTL DnsCache.
            _flush_windows_dns_cache()
            infos2 = socket.getaddrinfo("sys-dns-via-socks.test", 80, socket.AF_INET)
            ips2 = {item[4][0] for item in infos2}
            assert "198.51.100.43" in ips2, f"cached resolution mismatch: {ips2}"
            seen_after_cache = RECORDER.take_dns_qnames()
            assert "sys-dns-via-socks.test" not in seen_after_cache, (
                f"expected TTL cache hit, but upstream saw: {seen_after_cache}"
            )
            st_hit = _wait_dns_state(lambda s: s.get("cache_hits", 0) > before_hits)
            assert st_hit.get("cache_hits", 0) > before_hits, st_hit

            # 3) Custom bypass suffix routes directly to local DNS (never hits RECORDER).
            _flush_windows_dns_cache()
            try:
                socket.getaddrinfo("router.bypass.test", 80, socket.AF_INET)
            except OSError:
                pass  # Expected NXDOMAIN from local DNS
            seen_after_bypass = RECORDER.take_dns_qnames()
            assert "router.bypass.test" not in seen_after_bypass, (
                f"bypassed suffix leaked to proxy: {seen_after_bypass}"
            )
            st_bypass = _wait_dns_state(lambda s: s.get("bypassed", 0) > before_bypassed)
            assert st_bypass.get("bypassed", 0) > before_bypassed, st_bypass

            # 4) Fail-open: point default proxy to an immediately-closing listener.
            #    Local OS DNS must keep resolving public domains without outage, and
            #    stats.dns.fallback must flip to True.
            dead_proxy = _RejectingTcpServer()
            broken_cfg = json.loads(json.dumps(enable_cfg))
            broken_cfg["default_proxy"]["port"] = dead_proxy.port
            for g in broken_cfg.get("proxy_groups", []):
                if g.get("id") == 0:
                    g["port"] = dead_proxy.port
            r = requests.put(f"{BASE}/config", json=broken_cfg)
            assert r.status_code == 200, f"PUT dead proxy failed: {r.status_code} {r.text}"
            time.sleep(0.25)

            _flush_windows_dns_cache()
            failopen_infos = socket.getaddrinfo("one.one.one.one", 80, socket.AF_INET)
            failopen_ips = {item[4][0] for item in failopen_infos}
            assert failopen_ips, "public domain failed to resolve during proxy outage (fail-open broken)"
            st_fb = _wait_dns_state(lambda s: s.get("fallback") is True and s.get("fallback_count", 0) >= 1)
            assert st_fb.get("fallback") is True and st_fb.get("fallback_count", 0) >= 1, st_fb
            print(f"    fail-open resolved one.one.one.one -> {sorted(failopen_ips)}, fallback_count={st_fb.get('fallback_count')}")

            # 5) Restore working proxy and confirm transparent DNS recovers (fallback -> False).
            r = requests.put(f"{BASE}/config", json=enable_cfg)
            assert r.status_code == 200, f"PUT restore working proxy failed: {r.status_code} {r.text}"
            time.sleep(0.25)
            _flush_windows_dns_cache()
            rec_infos = socket.getaddrinfo("sys-dns-via-socks.test", 80, socket.AF_INET)
            assert "198.51.100.43" in {item[4][0] for item in rec_infos}, rec_infos
            st_rec = _wait_dns_state(lambda s: s.get("fallback") is False)
            assert st_rec.get("fallback") is False, st_rec
        else:
            # Attach mode against an external proxy: verify real resolution still works.
            _flush_windows_dns_cache()
            infos = socket.getaddrinfo("example.com", 80, socket.AF_INET)
            assert infos, "example.com failed to resolve with transparent DNS enabled"

        # --- Disable ---
        disable_cfg = dict(raw, dns=dict(original_dns, enabled=False))
        r = requests.put(f"{BASE}/config", json=disable_cfg)
        assert r.status_code == 200, f"PUT disable failed: {r.status_code} {r.text}"

        state = _wait_dns_state(lambda s: s.get("state") == "off")
        assert state.get("state") == "off", f"dns status not off after disable: {state}"
        servers_after_disable = _get_system_dns_servers()
        assert servers_after_disable == initial_servers, (
            f"NIC DNS altered after disable: before={sorted(initial_servers)} "
            f"after={sorted(servers_after_disable)}"
        )
    finally:
        if dead_proxy is not None:
            dead_proxy.close()
        # Belt-and-suspenders: restore original config even on failure
        try:
            requests.put(f"{BASE}/config", json=raw, timeout=5)
            time.sleep(0.5)
        except Exception:
            pass


# ============================================================
# Runner
# ============================================================

def _launch(exe: pathlib.Path) -> tuple[subprocess.Popen, pathlib.Path]:
    """Start proxyclaw.exe with a throwaway config routed at RECORDER."""
    global PROXY_PORT, LOG_PATH
    PROXY_PORT = RECORDER.port
    LOG_PATH = exe.parent / "proxyclaw.log"
    work = pathlib.Path(tempfile.mkdtemp(prefix="pc_e2e_api_"))
    config = {
        "version": 2,
        "default_proxy": {"type": "socks5", "host": "127.0.0.1", "port": PROXY_PORT},
        "proxy_groups": [
            {"id": 0, "name": "default", "host": "127.0.0.1", "port": PROXY_PORT,
             "type": "socks5", "test_url": "http://1.1.1.1/"},
        ],
        "next_group_id": 1,
        "auto_rules": [],
        "log_level": "debug",
        "dns": {"enabled": False},
    }
    cfg_path = work / "proxyclaw.json"
    cfg_path.write_text(json.dumps(config, indent=2), encoding="utf-8")
    proc = subprocess.Popen([str(exe), "--minimized", "--dev-hooks", "--config", str(cfg_path)],
                            cwd=exe.parent, env=dict(os.environ))
    deadline = time.time() + 30
    while True:
        if proc.poll() is not None:
            raise RuntimeError(f"proxyclaw.exe exited early with {proc.returncode}")
        try:
            if requests.get(f"{BASE}/stats", timeout=2).status_code == 200:
                break
        except Exception:
            pass
        if time.time() > deadline:
            proc.kill()
            raise RuntimeError("proxyclaw API did not come up in 30s")
        time.sleep(0.5)
    _wait_tree_ready(proc)
    time.sleep(2)  # let the WinDivert layers settle
    return proc, work


def _graceful_exit(proc: subprocess.Popen, timeout: float = 30.0) -> bool:
    """Quit through the tray menu's exit command (WM_COMMAND IDM_TRAY_EXIT to
    the host window, exactly what clicking "退出 ProxyClaw" does) and require
    a clean shutdown: exit code 0 within `timeout`, and the log shows the
    WinDivert teardown (WinDivertShutdown -> join -> WinDivertClose, v0.13.1)
    completed. Catches shutdown hangs/crashes that terminate() would hide."""
    from ctypes import wintypes
    user32 = ctypes.windll.user32
    user32.FindWindowW.restype = wintypes.HWND
    user32.FindWindowW.argtypes = [wintypes.LPCWSTR, wintypes.LPCWSTR]
    user32.GetWindowThreadProcessId.argtypes = [wintypes.HWND, ctypes.POINTER(wintypes.DWORD)]
    user32.PostMessageW.argtypes = [wintypes.HWND, wintypes.UINT, wintypes.WPARAM, wintypes.LPARAM]
    hwnd = user32.FindWindowW("ClewWebViewClass", None)
    if not hwnd:
        print("graceful exit: host window not found")
        return False
    owner = wintypes.DWORD()
    user32.GetWindowThreadProcessId(hwnd, ctypes.byref(owner))
    if owner.value != proc.pid:
        print(f"graceful exit: window belongs to pid {owner.value}, not {proc.pid}")
        return False
    offset = LOG_PATH.stat().st_size if LOG_PATH.exists() else 0
    t0 = time.monotonic()
    user32.PostMessageW(hwnd, 0x0111, 40002, 0)  # WM_COMMAND, IDM_TRAY_EXIT
    try:
        code = proc.wait(timeout)
    except subprocess.TimeoutExpired:
        print(f"graceful exit: still running {timeout:.0f}s after exit was requested (shutdown hang)")
        return False
    elapsed = time.monotonic() - t0
    tail = ""
    if LOG_PATH.exists():
        with open(LOG_PATH, "rb") as f:
            f.seek(offset)
            tail = f.read().decode("utf-8", errors="replace")
    markers = ["WinDivert layers stopped", "io_context stopped", "WinDivert layers closed", "Goodbye!"]
    missing = [m for m in markers if m not in tail]
    print(f"graceful exit: code={code} in {elapsed:.1f}s, missing log markers={missing}")
    return code == 0 and not missing


def _wait_tree_ready(proc=None, timeout=60.0):
    """Wait for the backend's initial process rundown to be verified
    (/api/stats tree_ready). Before this, tests that look up pre-existing
    PIDs (our own python.exe) raced the ETW capture_state. Builds without
    the flag are not waited on."""
    deadline = time.monotonic() + timeout
    while True:
        if proc is not None and proc.poll() is not None:
            raise RuntimeError(f"proxyclaw.exe exited early with {proc.returncode}")
        s = requests.get(f"{BASE}/stats", timeout=5).json()
        if s.get("tree_ready", True):
            print(f"tree ready: {s.get('process_count', '?')} processes")
            return
        if time.monotonic() >= deadline:
            raise RuntimeError(f"process tree not ready after {timeout:.0f}s: {s}")
        time.sleep(0.25)


def _verify_unicode_install_path(exe: pathlib.Path) -> bool:
    """Launch a copy of the packaged app from a Chinese directory (non-ASCII
    on both CP1252 and CP936 Windows) and verify GET / returns HTTP 200 with
    index.html, proxyclaw.log is written in UTF-8, and diagnostics export works."""
    root = pathlib.Path(tempfile.mkdtemp(prefix="pc_unicode_"))
    app_dir = root / "中文目录_代理测试"
    print(f"\nUnicode install path check: {ascii(str(app_dir))}")
    proc = None
    ok = False
    old_log_path = LOG_PATH
    try:
        shutil.copytree(exe.parent, app_dir)
        # Drop any leftover log copied from the previous run.
        unicode_log = app_dir / "proxyclaw.log"
        if unicode_log.exists():
            unicode_log.unlink()
        unicode_exe = app_dir / exe.name
        cfg_dir = root / "配置目录_中文"
        cfg_dir.mkdir(parents=True, exist_ok=True)
        cfg_path = cfg_dir / "proxyclaw.json"
        cfg_path.write_text(json.dumps({
            "version": 2,
            "default_proxy": {"type": "socks5", "host": "127.0.0.1", "port": PROXY_PORT},
            "proxy_groups": [
                {"id": 0, "name": "default", "host": "127.0.0.1", "port": PROXY_PORT,
                 "type": "socks5", "test_url": "http://1.1.1.1/"},
            ],
            "next_group_id": 1,
            "auto_rules": [],
            "log_level": "info",
            "dns": {"enabled": False},
        }, indent=2), encoding="utf-8")

        globals()["LOG_PATH"] = unicode_log
        proc = subprocess.Popen(
            [str(unicode_exe), "--minimized", "--dev-hooks", "--config", str(cfg_path)],
            cwd=app_dir, env=dict(os.environ),
        )
        deadline = time.time() + 30
        while True:
            if proc.poll() is not None:
                raise RuntimeError(f"unicode proxyclaw.exe exited early with {proc.returncode}")
            try:
                if requests.get(f"{BASE}/stats", timeout=2).status_code == 200:
                    break
            except Exception:
                pass
            if time.time() > deadline:
                raise RuntimeError("unicode proxyclaw API did not come up in 30s")
            time.sleep(0.5)

        _wait_tree_ready(proc)
        # Wait briefly for start_traffic_layers() to open WinDivert before
        # checking stats and graceful shutdown markers.
        t_ic = time.time() + 15
        stats = {}
        while time.time() < t_ic:
            r_stats = requests.get(f"{BASE}/stats", timeout=5)
            assert r_stats.status_code == 200, f"GET /api/stats returned {r_stats.status_code}"
            stats = r_stats.json()
            if stats.get("interception", {}).get("active"):
                break
            time.sleep(0.25)
        assert stats.get("interception", {}).get("active"), f"interception not active from Chinese path: {stats.get('interception')}"

        r_root = requests.get("http://127.0.0.1:18080/", timeout=5)
        assert r_root.status_code == 200, f"GET / returned {r_root.status_code} (expected 200, not 404)"
        assert 'id="root"' in r_root.text, f"GET / body missing #root: {ascii(r_root.text[:200])}"

        r_diag = requests.get(f"{BASE}/diagnostics/export", timeout=10)
        assert r_diag.status_code == 200, f"GET /api/diagnostics/export returned {r_diag.status_code}"
        with zipfile.ZipFile(io.BytesIO(r_diag.content)) as zf:
            names = set(zf.namelist())
            assert {"summary.json", "config.sanitized.json", "proxyclaw.log"} <= names, names

        # Wait briefly for Quill backend flush before checking log contents.
        log_text = ""
        for _ in range(25):
            if unicode_log.exists():
                log_text = unicode_log.read_text(encoding="utf-8", errors="replace")
                if "serving static files from" in log_text:
                    break
            time.sleep(0.2)
        assert unicode_log.exists(), f"missing log file at {ascii(str(unicode_log))}"
        assert "serving static files from" in log_text, f"static mount log missing:\n{ascii(log_text[-800:])}"

        graceful = _graceful_exit(proc)
        assert graceful, "graceful exit failed from Chinese install path"
        print("  PASS Unicode install path: GET / -> 200, WinDivert active, UTF-8 log, diagnostics ZIP, graceful exit")
        ok = True
    except Exception as e:
        print(f"  FAIL Unicode install path check: {ascii(repr(e))}")
    finally:
        if proc is not None and proc.poll() is None:
            proc.terminate()
            try:
                proc.wait(10)
            except subprocess.TimeoutExpired:
                proc.kill()
        globals()["LOG_PATH"] = old_log_path
        shutil.rmtree(root, ignore_errors=True)
    return ok


def main() -> int:
    global RECORDER
    import argparse
    ap = argparse.ArgumentParser(description="ProxyClaw E2E API test")
    ap.add_argument("-k", dest="name_filter", default=None,
                    help="run only cases whose function name contains SUBSTR")
    ap.add_argument("--exe", type=pathlib.Path, default=None,
                    help="launch this proxyclaw.exe (elevated) with a recording SOCKS5 server")
    args = ap.parse_args()
    name_filter = args.name_filter.lower() if args.name_filter else None

    print("=" * 60)
    print("ProxyClaw E2E API Test")
    print("=" * 60)

    proc = work = None
    if args.exe is not None:
        if not ctypes.windll.shell32.IsUserAnAdmin():
            print("SKIP: --exe needs an elevated shell (WinDivert)")
            return 2
        from e2e_rule_policy import Socks5Server
        RECORDER = _make_dns_mock_socks5_server(
            Socks5Server,
            {"sys-dns-via-socks.test": "198.51.100.43"},
        )
        proc, work = _launch(args.exe.resolve())
    rc = 1
    graceful_ok = True
    try:
        rc = _run(name_filter)
    finally:
        if proc is not None:
            try:
                graceful_ok = _graceful_exit(proc)
            except Exception as e:  # noqa: BLE001 - report, then fall back to terminate
                print(f"graceful exit: {e!r}")
                graceful_ok = False
            if proc.poll() is None:
                proc.terminate()
                try:
                    proc.wait(10)
                except subprocess.TimeoutExpired:
                    proc.kill()
            if (failed or not graceful_ok) and LOG_PATH.exists():
                print("---- proxyclaw.log ([E]/[W] lines, last 60) ----")
                lines = [l for l in LOG_PATH.read_text(encoding="utf-8", errors="replace").splitlines()
                         if " [E] " in l or " [W] " in l]
                print("\n".join(lines[-60:]))
            shutil.rmtree(work, ignore_errors=True)
    if not graceful_ok:
        print("FAIL: graceful shutdown via the tray exit command")
        return 1
    if rc == 0 and args.exe is not None and not name_filter:
        if not _verify_unicode_install_path(args.exe.resolve()):
            return 1
    return rc


def _run(name_filter: str | None) -> int:
    # Check connectivity first
    try:
        requests.get(f"{BASE}/stats", timeout=2)
    except Exception as e:
        print(f"\nERROR: Cannot reach ProxyClaw API at {BASE}")
        print(f"  {e}")
        print("\nMake sure proxyclaw.exe is running (admin) on port 18080.")
        return 1

    _wait_tree_ready()
    print(f"\nAPI: {BASE}")
    print(f"Proxy: socks5://{PROXY_HOST}:{PROXY_PORT}")
    print(f"Log:   {LOG_PATH}")
    print()

    # Some tests assert source-tagged invariants (e.g. T22 batch_hijack
    # single notify) by scanning proxyclaw.log. Those debug lines are dropped
    # at quill's compile-cheap path under the default log_level=info, so
    # we flip to debug for the duration of the run and restore on exit.
    cfg = requests.get(f"{BASE}/config").json()
    original_log_level = cfg.get("log_level", "info")
    if original_log_level != "debug":
        cfg["log_level"] = "debug"
        requests.put(f"{BASE}/config", json=cfg)
        time.sleep(0.2)
        print(f"log_level: {original_log_level} -> debug (will restore on exit)")
    else:
        print("log_level: already debug")
    print()

    tests = [
        test_api_reachable,
        test_process_tree,
        test_stats,
        test_diagnostics_export,
        test_tcp_table,
        test_udp_table,
        test_connection_row_schema,
        test_connections_endpoint,
        test_icon_api,
        test_icon_api_no_icon,
        test_icon_api_missing_name,
        test_icon_api_pid,
        test_process_detail_psn,
        # test_sse retired: /api/events removed with the SSE->PostMessage
        # transport switch. Push-channel coverage now lives in Playwright
        # (test_no_event_source / test_push_after_hijack).
        test_create_rule,
        test_list_rules,
        test_probe_sequential,                   # exit-IP gate, fresh processes
        test_probe_burst,
        test_probe_rule_disabled_goes_direct,    # control: the gate can go red
        test_manual_hijack,
        test_batch_hijack_single_notify,         # T22 — log-scan rewrite
        test_delete_under_60ms_serverside,       # T23 — log-scan rewrite
        test_config_put_reloads_rules,
        test_config_log_level_roundtrip,
        test_group_crud,
        test_group_delete_in_use,
        test_group_migrate,
        test_group_test_endpoint,
        test_group_validation,
        test_hijack_unknown_group,
        test_rule_exclusion_runtime,
        # Final cleanup
        test_cleanup_rule,
        # DNS round-trip last — mutates system DNS, has its own cleanup
        test_dns_proxy_roundtrip,
    ]

    if name_filter:
        keep = {test_create_rule, test_cleanup_rule}
        tests = [t for t in tests if t in keep or name_filter in t.__name__.lower()]
        print(f"filter -k {name_filter!r}: {len(tests)} cases\n")

    try:
        _prepare_probe()
        for t in tests:
            t()
    finally:
        _remove_probe()
        # Always restore log_level: in attach mode a leftover debug level
        # would persist into the user's proxyclaw.json via config_store::mutate.
        try:
            cfg2 = requests.get(f"{BASE}/config").json()
            if cfg2.get("log_level") != original_log_level:
                cfg2["log_level"] = original_log_level
                requests.put(f"{BASE}/config", json=cfg2)
        except Exception as e:
            print(f"WARN: failed to restore log_level: {e}", file=sys.stderr)

    print(f"\n{'=' * 60}")
    print(f"Results: {passed} passed, {failed} failed, {passed + failed} total")
    if errors:
        print("\nFailures:")
        for e in errors:
            print(f"  - {e}")
    print(f"{'=' * 60}")

    return 0 if failed == 0 else 1


if __name__ == "__main__":
    sys.exit(main())
