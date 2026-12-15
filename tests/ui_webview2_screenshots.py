"""Real-window screenshot test for the WebView2 build of proxyclaw.exe.

Launches proxyclaw.exe with a throwaway config and
WEBVIEW2_ADDITIONAL_BROWSER_ARGUMENTS=--remote-debugging-port=<port> (the host
merges that env var into its own browser arguments, see
src/ui/webview_app.hpp), attaches Playwright over CDP to the app's own page and
screenshots every tab, the rule editor, the raw JSON editor, the log viewer and
both themes. Console errors and page errors fail the run.

    python tests/ui_webview2_screenshots.py --exe dist/<pkg>/proxyclaw.exe --out build/ui-screenshots

Needs: pip install playwright (no browser download: connect_over_cdp only).
"""
from __future__ import annotations

import argparse
import json
import os
import pathlib
import re
import secrets
import shutil
import socket
import struct
import subprocess
import sys
import tempfile
import threading
import time
import urllib.request

from playwright.sync_api import sync_playwright, expect

# GitHub's windows-2025 runner desktop is 1024x768; the host clamps the window
# to the work area (1024x720 with the taskbar), so ask for exactly that.
WIDTH, HEIGHT = 1024, 720


def wait_cdp(port: int, proc: subprocess.Popen, timeout: float = 60) -> None:
    deadline = time.time() + timeout
    while time.time() < deadline:
        if proc.poll() is not None:
            raise RuntimeError(f"proxyclaw.exe exited early with {proc.returncode}")
        try:
            with urllib.request.urlopen(f"http://127.0.0.1:{port}/json/version", timeout=2) as r:
                json.load(r)
                return
        except Exception:
            time.sleep(0.5)
    raise RuntimeError(f"WebView2 CDP endpoint on :{port} did not come up in {timeout}s")


def wait_app_target(port: int, proc: subprocess.Popen, timeout: float = 60) -> None:
    """Wait until the WebView navigated to the app before attaching Playwright:
    attaching while the target is still about:blank leaves Playwright with a
    stale about:blank page after WebView2 swaps renderers on navigation."""
    deadline = time.time() + timeout
    while time.time() < deadline:
        if proc.poll() is not None:
            raise RuntimeError(f"proxyclaw.exe exited early with {proc.returncode}")
        try:
            with urllib.request.urlopen(f"http://127.0.0.1:{port}/json/list", timeout=2) as r:
                targets = json.load(r)
            if any(t.get("type") == "page" and t.get("url", "").startswith("http://127.0.0.1")
                   and "/api/session" not in t.get("url", "") for t in targets):
                return
        except Exception:
            pass
        time.sleep(0.5)
    raise RuntimeError(f"WebView2 never navigated to the app within {timeout}s")


def find_app_page(browser, timeout: float = 30):
    deadline = time.time() + timeout
    while time.time() < deadline:
        for ctx in browser.contexts:
            for page in ctx.pages:
                if page.url.startswith(("http://127.0.0.1", "http://localhost")):
                    return page
        time.sleep(0.5)
    urls = [p.url for c in browser.contexts for p in c.pages]
    raise RuntimeError(f"app page not found among CDP targets: {urls}")


def find_window_title(pid: int, class_name: str = "ClewWebViewClass") -> str | None:
    """Return the real Win32 HWND title (GetWindowTextW) for `pid`'s host window."""
    if sys.platform != "win32":
        return None
    import ctypes
    from ctypes import wintypes

    user32 = ctypes.windll.user32
    enum_cb_t = ctypes.WINFUNCTYPE(wintypes.BOOL, wintypes.HWND, wintypes.LPARAM)
    user32.EnumWindows.argtypes = [enum_cb_t, wintypes.LPARAM]
    user32.EnumWindows.restype = wintypes.BOOL
    user32.GetWindowThreadProcessId.argtypes = [wintypes.HWND, ctypes.POINTER(wintypes.DWORD)]
    user32.GetWindowThreadProcessId.restype = wintypes.DWORD
    user32.GetClassNameW.argtypes = [wintypes.HWND, wintypes.LPWSTR, ctypes.c_int]
    user32.GetClassNameW.restype = ctypes.c_int
    user32.GetWindowTextLengthW.argtypes = [wintypes.HWND]
    user32.GetWindowTextLengthW.restype = ctypes.c_int
    user32.GetWindowTextW.argtypes = [wintypes.HWND, wintypes.LPWSTR, ctypes.c_int]
    user32.GetWindowTextW.restype = ctypes.c_int

    found: list[str] = []

    def cb(hwnd, _lparam):
        owner = wintypes.DWORD(0)
        user32.GetWindowThreadProcessId(hwnd, ctypes.byref(owner))
        if owner.value != pid:
            return True
        cls = ctypes.create_unicode_buffer(128)
        if user32.GetClassNameW(hwnd, cls, len(cls)) == 0 or cls.value != class_name:
            return True
        length = user32.GetWindowTextLengthW(hwnd)
        buf = ctypes.create_unicode_buffer(length + 1)
        user32.GetWindowTextW(hwnd, buf, length + 1)
        found.append(buf.value)
        return False

    user32.EnumWindows(enum_cb_t(cb), 0)
    return found[0] if found else None


TARGET_EXE = "pc-shot-target.exe"

# Network view demo (v0.14 #4): renamed python.exe copies whose connections
# show the 代理 · 规则 cell with real rule names. NET_EXE is matched by two
# rules (a conflict: the first decides, the second is shadowed) and holds
# one connection opened BEFORE a routing change (a manual hijack of
# MANUAL_EXE bumps config_version, so that row shows 规则已变更) and two
# opened after (one proxied, one sent direct by the rule's port exclude).
NET_EXE = "pc-shot-net.exe"
MANUAL_EXE = "pc-shot-manual.exe"
NET_RULE_NAME = "Python 网络"

NET_PROBE = r"""
import socket, sys
held = []
def conn(host, port):
    try:
        s = socket.create_connection((host, port), timeout=10)
    except OSError as e:
        return "ERR:%s" % e.__class__.__name__
    held.append(s)
    return str(s.getsockname()[1])
if sys.argv[1] == "net":
    print("A", conn("1.1.1.1", 80), flush=True)
    sys.stdin.readline()
    print("B", conn("1.0.0.1", 80), conn("1.1.1.1", 443), flush=True)
else:
    print("READY", flush=True)
    sys.stdin.readline()
    print("M", conn("1.0.0.1", 443), flush=True)
sys.stdin.readline()
"""


class HoldingSocks5:
    """SOCKS5 CONNECT server that answers success and holds the connection
    open without dialling out: proxied demo rows stay ESTABLISHED and need
    no internet. Records requested destinations."""

    def __init__(self) -> None:
        self.seen: list[tuple[str, int]] = []
        self.conns: list[socket.socket] = []
        self.listener = socket.socket()
        self.listener.bind(("127.0.0.1", 0))
        self.listener.listen(32)
        self.port = self.listener.getsockname()[1]
        threading.Thread(target=self._accept, daemon=True).start()

    def _accept(self) -> None:
        while True:
            try:
                c, _ = self.listener.accept()
            except OSError:
                return
            threading.Thread(target=self._serve, args=(c,), daemon=True).start()

    def _serve(self, c: socket.socket) -> None:
        try:
            c.settimeout(10)
            _, n = c.recv(2)
            c.recv(n)
            c.sendall(b"\x05\x00")
            head = c.recv(4)
            atyp = head[3]
            if atyp == 1:
                host = socket.inet_ntoa(c.recv(4))
            elif atyp == 3:
                host = c.recv(c.recv(1)[0]).decode()
            else:
                host = socket.inet_ntop(socket.AF_INET6, c.recv(16))
            port = struct.unpack("!H", c.recv(2))[0]
            self.seen.append((host, port))
            c.sendall(b"\x05\x00\x00\x01" + socket.inet_aton("0.0.0.0") + b"\x00\x00")
            c.settimeout(None)
            self.conns.append(c)   # held until the harness exits
        except (OSError, IndexError, ValueError):
            c.close()

    def close(self) -> None:
        self.listener.close()
        for c in self.conns:
            c.close()


def api(token: str, path: str, method: str = "GET", body: dict | None = None):
    data = json.dumps(body).encode() if body is not None else None
    req = urllib.request.Request(f"http://127.0.0.1:18080/api{path}", data=data, method=method,
                                 headers={"X-ProxyClaw-Token": token, "Content-Type": "application/json"})
    with urllib.request.urlopen(req, timeout=5) as r:
        return json.load(r)


def start_network_demo(token: str, probes: dict[str, pathlib.Path], script: pathlib.Path,
                       console: list[str]) -> list[subprocess.Popen]:
    """Drive the demo helpers (see NET_EXE). Best effort: a failure is logged
    and the network shots below then report what is missing."""
    procs: list[subprocess.Popen] = []

    def spawn(exe: pathlib.Path, role: str) -> subprocess.Popen:
        p = subprocess.Popen([str(exe), str(script), role], stdin=subprocess.PIPE,
                             stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, text=True)
        procs.append(p)
        return p

    def say(p: subprocess.Popen) -> None:
        p.stdin.write("\n")
        p.stdin.flush()

    net = spawn(probes[NET_EXE], "net")
    console.append(f"[info] demo net: {net.stdout.readline().strip()}")
    manual = spawn(probes[MANUAL_EXE], "manual")
    console.append(f"[info] demo manual: {manual.stdout.readline().strip()}")
    # The manual hijack is the routing change: net's first row predates it.
    deadline = time.time() + 20
    while True:
        try:
            api(token, f"/hijack/{manual.pid}", "POST", {"group_id": 0})
            break
        except Exception as e:  # noqa: BLE001  (process not in the tree yet)
            if time.time() > deadline:
                console.append(f"[info] demo manual hijack failed: {e!r}")
                break
            time.sleep(0.5)
    time.sleep(0.5)
    say(manual)
    console.append(f"[info] demo manual: {manual.stdout.readline().strip()}")
    say(net)
    console.append(f"[info] demo net: {net.stdout.readline().strip()}")
    return procs

# Readiness is polled from Python with page.evaluate rather than
# Page.wait_for_function. The latter first used rAF polling, which never
# re-evaluated without a compositor frame (run 42372296123); with timer
# polling it still timed out after the reload on run 43813582229 (main
# 6df2a1c) while a page.evaluate right after the timeout saw #root with two
# children, rAF firing and the app polling /api: most likely the in-page poll
# task was lost across the reload's execution-context swap. A Python loop re-issues
# each check in the current context and retries one that hits a context
# being torn down.
POLL_MS = 200


def wait_js(page, expr: str, timeout_ms: int = 30000) -> None:
    """Wait until the JS expression is truthy in the page's current context."""
    deadline = time.monotonic() + timeout_ms / 1000
    last_error = None
    while True:
        try:
            if page.evaluate(expr):
                return
            last_error = None
        except Exception as e:  # noqa: BLE001 - context destroyed during navigation
            last_error = e
        if time.monotonic() >= deadline:
            raise TimeoutError(f"wait_js timed out after {timeout_ms} ms: {expr}"
                               + (f" (last error: {last_error!r})" if last_error else ""))
        time.sleep(POLL_MS / 1000)

# Chromium flags that keep an occluded / unfocused CI window rendering at full
# rate (native occlusion tracking otherwise stops frames, and with them rAF and
# screenshots).
RENDER_ARGS = ("--disable-features=CalculateNativeWinOcclusion "
               "--disable-backgrounding-occluded-windows "
               "--disable-renderer-backgrounding "
               "--disable-background-timer-throttling")

DIAG_JS = """async () => {
  const raf = await Promise.race([
    new Promise(r => requestAnimationFrame(() => r(true))),
    new Promise(r => setTimeout(() => r(false), 2000)),
  ]);
  const root = document.querySelector('#root');
  return {url: location.href.replace(/token=[^&#]+/, 'token=***'),
          readyState: document.readyState, visibility: document.visibilityState,
          focus: document.hasFocus(), rafFired: raf,
          root: root ? root.childElementCount : null,
          scripts: [...document.scripts].map(s => s.src.split('/').pop())};
}"""


def page_diag(page) -> str:
    """Snapshot of the page state for a failed wait (evaluate does not need rAF)."""
    try:
        return json.dumps(page.evaluate(DIAG_JS), ensure_ascii=False)
    except Exception as e:  # noqa: BLE001
        return f"diag unavailable: {e!r}"


def wait_tree_ready(token: str, proc: subprocess.Popen, timeout: float = 60) -> int:
    """Wait for the backend to report its initial process rundown verified
    against the OS process list (/api/stats tree_ready) and return its
    process count. Run 42180806121 attempt 1 showed a tree stuck at 20 of
    ~150 processes for the whole session (rundown dropped at startup); the
    backend now detects and repairs that, and this makes the harness wait
    for it instead of screenshotting a partial tree."""
    deadline = time.time() + timeout
    last = None
    while time.time() < deadline:
        if proc.poll() is not None:
            raise RuntimeError(f"proxyclaw.exe exited early with {proc.returncode}")
        try:
            req = urllib.request.Request("http://127.0.0.1:18080/api/stats",
                                         headers={"X-ProxyClaw-Token": token})
            with urllib.request.urlopen(req, timeout=3) as r:
                last = json.load(r)
            if last.get("tree_ready", True):
                return int(last.get("process_count") or 0)
        except Exception:
            pass
        time.sleep(0.5)
    raise RuntimeError(f"backend process tree not ready within {timeout}s: {last}")


def main() -> int:
    # The runner console is cp1252; Playwright errors quote Chinese locators.
    sys.stdout.reconfigure(encoding="utf-8", errors="replace")
    sys.stderr.reconfigure(encoding="utf-8", errors="replace")
    ap = argparse.ArgumentParser()
    ap.add_argument("--exe", required=True, type=pathlib.Path)
    ap.add_argument("--out", required=True, type=pathlib.Path)
    ap.add_argument("--port", type=int, default=9222)
    args = ap.parse_args()

    exe = args.exe.resolve()
    out = args.out.resolve()
    shutil.rmtree(out, ignore_errors=True)
    out.mkdir(parents=True)
    work = pathlib.Path(tempfile.mkdtemp(prefix="pc_ui_shots_"))
    token = secrets.token_hex(32)

    socks = HoldingSocks5()
    config = {
        "version": 2,
        "default_proxy": {"type": "socks5", "host": "127.0.0.1", "port": socks.port},
        "proxy_groups": [
            {"id": 0, "name": "default", "host": "127.0.0.1", "port": socks.port,
             "type": "socks5", "test_url": "http://1.1.1.1/"},
            {"id": 1, "name": "香港节点", "host": "hk.example.invalid", "port": 1080,
             "type": "socks5", "test_url": "https://1.1.1.1/"},
        ],
        "next_group_id": 2,
        "auto_rules": [
            {"id": "ui-shot-1", "name": "Chrome via proxy", "enabled": True,
             "process_name": "chrome.exe", "proxy_group_id": 0},
            {"id": "ui-shot-2", "name": "Python direct", "enabled": False,
             "process_name": "python.exe", "proxy_group_id": 1},
            # Matches only the idle helper spawned below (a renamed ping.exe:
            # ICMP only, so proxying it changes nothing) for the
            # per-process exclude screenshots.
            {"id": "ui-shot-3", "name": "Exclude demo", "enabled": True,
             "process_name": TARGET_EXE, "proxy_group_id": 0},
            # Network view demo: two rules for NET_EXE (conflict). The first
            # decides (group 0, port 443 direct); the second is shadowed.
            {"id": "ui-shot-4", "name": NET_RULE_NAME, "enabled": True,
             "process_name": NET_EXE, "proxy_group_id": 0, "protocol": "tcp",
             "dst_filter": {"include_cidrs": [], "exclude_cidrs": [],
                            "include_ports": [], "exclude_ports": ["443"]}},
            {"id": "ui-shot-5", "name": "开发工具", "enabled": True,
             "process_name": "pc-shot-net*.exe", "proxy_group_id": 1},
        ],
        "log_level": "info",
        "dns": {"enabled": False},
        "ui": {"window_width": WIDTH, "window_height": HEIGHT,
               "close_to_tray": False, "dark_mode": True},
    }
    # The rules page shows a rule as 自定义 when its legacy `proxy` address
    # differs from its group's; rules without one default to 127.0.0.1:7890.
    # Keep group-0 rules (and the shadowed demo rule) on their group's
    # address now that group 0 points at the demo SOCKS5 server.
    groups = {g["id"]: g for g in config["proxy_groups"]}
    for r in config["auto_rules"]:
        if r["id"] != "ui-shot-2":   # stays 自定义, as before
            g = groups[r["proxy_group_id"]]
            r["proxy"] = {"type": "socks5", "host": g["host"], "port": g["port"]}
    cfg_path = work / "proxyclaw.json"
    cfg_path.write_text(json.dumps(config, indent=2, ensure_ascii=False), encoding="utf-8")

    env = dict(os.environ, PROXYCLAW_API_TOKEN=token,
               WEBVIEW2_ADDITIONAL_BROWSER_ARGUMENTS=f"--remote-debugging-port={args.port} {RENDER_ARGS}")
    # Long-lived helper process the "Exclude demo" rule matches.
    target = None
    try:
        target_exe = work / TARGET_EXE
        shutil.copy2(pathlib.Path(os.environ.get("SystemRoot", r"C:\Windows")) / "System32" / "PING.EXE", target_exe)
        target = subprocess.Popen([str(target_exe), "-n", "900", "127.0.0.1"],
                                  stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    except OSError as e:
        print(f"(exclude demo target not started: {e})")
    # python.exe needs its DLLs next to it: the renamed copies live in the
    # interpreter's own directory and are removed at the end.
    py_dir = pathlib.Path(sys.executable).resolve().parent
    demo_script = work / "net_probe.py"
    demo_script.write_text(NET_PROBE, encoding="utf-8")
    demo_probes: dict[str, pathlib.Path] = {}
    try:
        for name in (NET_EXE, MANUAL_EXE):
            demo_probes[name] = py_dir / name
            shutil.copy2(sys.executable, demo_probes[name])
    except OSError as e:
        print(f"(network demo probes not created: {e})")
        demo_probes.clear()
    demo_procs: list[subprocess.Popen] = []
    proc = subprocess.Popen([str(exe), "--dev-hooks", "--config", str(cfg_path)], cwd=exe.parent, env=env)

    console: list[str] = []
    problems: list[str] = []
    shots: list[str] = []
    rc = 1
    close_requested = False
    try:
        wait_cdp(args.port, proc)
        wait_app_target(args.port, proc)
        if sys.platform == "win32":
            hwnd_title = find_window_title(proc.pid)
            if hwnd_title != "ProxyClaw":
                problems.append(f"unexpected Win32 window title: {hwnd_title!r} (expected 'ProxyClaw')")
        with sync_playwright() as p:
            browser = p.chromium.connect_over_cdp(f"http://127.0.0.1:{args.port}")
            page = find_app_page(browser)

            def on_console(msg):
                line = f"[{msg.type}] {msg.text}"
                loc = msg.location or {}
                if loc.get("url"):
                    line += f"  ({loc.get('url', '').split('?')[0]}:{loc.get('lineNumber')})"
                console.append(line)
                if msg.type == "error":
                    problems.append("console error: " + line)

            def on_pageerror(err):
                console.append(f"[pageerror] {err.stack or err}")
                problems.append(f"page error: {err}")

            page.on("console", on_console)
            page.on("pageerror", on_pageerror)
            # Let the initial navigation finish before reloading: interrupting
            # an in-flight first load over CDP intermittently leaves #root empty
            # on busy CI runners.
            try:
                page.wait_for_load_state("load", timeout=15000)
            except Exception as e:  # noqa: BLE001
                console.append(f"[info] pre-reload load wait: {e!r}")
            # Reload so console output from the very first render is captured.
            # The URL carries the session token, so a reload keeps auth.
            page.reload(wait_until="load", timeout=30000)

            vp = page.evaluate("[innerWidth, innerHeight, devicePixelRatio]")
            console.append(f"[info] viewport {vp}")
            print(f"viewport (real window client area): {vp}")

            try:
                wait_js(page, "document.querySelector('#root')?.childElementCount > 0", timeout_ms=15000)
            except TimeoutError:
                console.append(f"[info] #root empty after first reload, retrying once: {page_diag(page)}")
                page.reload(wait_until="load", timeout=30000)
                wait_js(page, "document.querySelector('#root')?.childElementCount > 0", timeout_ms=25000)
            finally:
                console.append(f"[info] after reload {page_diag(page)}")
            page.get_by_role("tablist", name="主导航").wait_for(timeout=30000)
            # The title-bar status chip (● 18080) replaced the footer.
            page.locator('[data-connected="true"]').wait_for(timeout=30000)
            # Process tree data arrives over the WebView2 push channel after the
            # ready handshake; wait until at least one process row is shown.
            try:
                page.locator("[data-depth]").first.wait_for(timeout=15000)
            except Exception:
                # One explicit replay request in case the first push raced reload.
                try:
                    page.evaluate("window.chrome?.webview?.postMessage({ type: 'ready' })")
                except Exception:
                    pass
                page.locator("[data-depth]").first.wait_for(timeout=20000)
            # The first push can predate the end of the initial rundown. Wait
            # for the backend to verify its tree, then for the UI to show (at
            # least most of) it and stop changing, so every screenshot below
            # sees the full tree including proxyclaw.exe itself.
            backend_count = wait_tree_ready(token, proc)
            want = max(1, int(backend_count * 0.7))
            proc_count_expr = f"Number(document.querySelector('[data-testid=process-count]')?.textContent) >= {want}"
            try:
                wait_js(page, proc_count_expr, timeout_ms=10000)
            except TimeoutError:
                cur_diag = page.evaluate(
                    "({count: document.querySelector('[data-testid=process-count]')?.textContent, "
                    "roots: window.__clew_debug?.tree?.()?.length ?? null, "
                    "connected: window.__clew_debug?.connected?.() ?? null})"
                )
                console.append(
                    f"[info] process-count < {want} (backend={backend_count}, ui={cur_diag}); "
                    "re-sending ready handshake"
                )
                page.evaluate("window.chrome?.webview?.postMessage({ type: 'ready' })")
                try:
                    wait_js(page, proc_count_expr, timeout_ms=25000)
                except TimeoutError as e:
                    final_diag = page.evaluate(
                        "({count: document.querySelector('[data-testid=process-count]')?.textContent, "
                        "roots: window.__clew_debug?.tree?.()?.length ?? null, "
                        "connected: window.__clew_debug?.connected?.() ?? null})"
                    )
                    raise TimeoutError(
                        f"{e} (backend_count={backend_count}, want={want}, ui={final_diag})"
                    ) from e
            settle_start = stable_since = time.time()
            prev = None
            while time.time() - stable_since < 1.5:
                cur = page.evaluate("document.querySelector('[data-testid=process-count]')?.textContent")
                if cur != prev:
                    stable_since, prev = time.time(), cur
                if time.time() - settle_start > 20:  # churn never settles: go on
                    break
                page.wait_for_timeout(250)
            count = page.evaluate("document.querySelector('[data-testid=process-count]')?.textContent")
            console.append(f"[info] process count {count}")
            print(f"process count: {count}")
            if len(demo_probes) == 2:
                demo_procs = start_network_demo(token, demo_probes, demo_script, console)
            page.wait_for_timeout(1000)

            def shot(name: str) -> None:
                page.wait_for_timeout(400)
                path = out / f"{len(shots) + 1:02d}-{name}.png"
                page.screenshot(path=str(path))
                shots.append(path.name)
                print(f"saved {path.name}")

            def set_dark(want: bool) -> None:
                if page.evaluate("document.documentElement.classList.contains('dark')") != want:
                    page.get_by_title("切换主题").click()
                wait_js(page,
                    f"document.documentElement.classList.contains('dark') === {str(want).lower()}")

            def tab(name: str) -> None:
                page.get_by_role("tab", name=re.compile("^" + name)).click()
                expect(page.get_by_role("tab", name=re.compile("^" + name))).to_have_attribute(
                    "data-state", "active")

            def close_dialog() -> None:
                page.get_by_role("dialog").get_by_role("button", name="关闭", exact=True).first.click()
                expect(page.get_by_role("dialog")).to_have_count(0)

            def close_json_editor() -> None:
                # The config editor replaces the settings page inline (not a dialog).
                page.get_by_role("button", name="关闭", exact=True).last.click()
                expect(page.locator(".cm-editor")).to_have_count(0)

            def network_rules_view() -> None:
                """Filter the table to the demo helpers and check the 代理 · 规则
                cells: real rule names, the conflict and stale markers, no
                clipped label."""
                filt = page.get_by_placeholder("筛选地址或状态…")
                filt.fill("pc-shot")
                try:
                    page.locator('[data-testid="hit-conflict"]').first.wait_for(timeout=20000)
                    page.locator('[data-testid="hit-stale"]').first.wait_for(timeout=20000)
                    page.locator('[data-testid="hit-rule"]', has_text="手动").first.wait_for(timeout=20000)
                except Exception as e:  # noqa: BLE001
                    problems.append(f"network rule cells missing: {e.__class__.__name__}")
                cells = page.evaluate("""() => [...document.querySelectorAll('[data-testid=proxy-cell]')].map(c => {
                    const r = c.querySelector('[data-testid=hit-rule]')
                    const cell = c.closest('[role=cell]')
                    return { text: c.textContent, clipped: r ? r.scrollWidth > r.clientWidth + 1 : false,
                             overflow: cell ? cell.scrollWidth > cell.clientWidth + 1 : false }
                })""")
                console.append(f"[info] network rule cells {cells}")
                print(f"network rule cells: {cells}")
                if not any(NET_RULE_NAME in (c["text"] or "") for c in cells):
                    problems.append(f"rule name {NET_RULE_NAME!r} not shown: {cells}")
                bad = [c for c in cells if c["overflow"] or (NET_RULE_NAME in (c["text"] or "") and c["clipped"])]
                if bad:
                    problems.append(f"network rule cell clipped: {bad}")

            set_dark(True)
            tab("网络")
            shot("network-dark")
            if demo_procs:
                network_rules_view()
                shot("network-rules-dark")
                # Tooltip of the stale + conflicting row (opened before the change).
                stale_cell = page.locator('[data-testid="proxy-cell"]',
                                          has=page.locator('[data-testid="hit-stale"]')).first
                try:
                    stale_cell.hover(timeout=10000)
                    page.get_by_role("tooltip").first.wait_for(timeout=5000)
                    shot("network-rule-tooltip-dark")
                except Exception as e:  # noqa: BLE001
                    problems.append(f"rule tooltip not shown: {e.__class__.__name__}")
                page.mouse.move(5, 5)
                page.get_by_placeholder("筛选地址或状态…").fill("")
            # Select a process (prefer proxyclaw itself) for the per-process view.
            page.get_by_placeholder("搜索 PID 或进程名称…").fill("proxyclaw")
            # The process tree precedes the connections table in DOM order.
            pc_row = page.locator('[data-depth] span[title="proxyclaw.exe"]').first
            pc_row.wait_for(state="visible", timeout=30000)
            pc_row.click(timeout=30000)
            page.wait_for_timeout(1500)
            # Playwright scrolls the clicked (deeply indented) row into view
            # horizontally; a mouse user would not, so undo that.
            page.evaluate("document.querySelectorAll('*').forEach(e => { if (e.scrollLeft) e.scrollLeft = 0 })")
            # The selected row is deeply nested; with the indent cap its name
            # must still fit the sidebar without being cut off.
            fit = page.evaluate("""() => {
                const el = [...document.querySelectorAll('span[title="proxyclaw.exe"]')][0]
                const row = el?.closest('[data-depth]')
                return el ? { depth: Number(row?.dataset.depth), scroll: el.scrollWidth, client: el.clientWidth } : null
            }""")
            console.append(f"[info] selected tree row {fit}")
            print(f"selected tree row: {fit}")
            if not fit or fit["scroll"] > fit["client"] + 1:
                problems.append(f"process tree name truncated: {fit}")
            # The header path middle-truncates; the exe name must stay visible.
            path_fit = page.evaluate("""() => {
                const box = document.querySelector('[data-testid=process-path]')
                const exe = box?.querySelector(':scope > .shrink-0')
                if (!box || !exe) return null
                const b = box.getBoundingClientRect(), e = exe.getBoundingClientRect()
                return { exe: exe.textContent, inside: e.right <= b.right + 1 && e.width > 0 }
            }""")
            console.append(f"[info] header path {path_fit}")
            if not path_fit or not path_fit["inside"]:
                problems.append(f"header exe name clipped: {path_fit}")
            shot("network-selected-process-dark")

            # Per-process exclude: an auto-proxied process offers 此进程不走代理
            # in the header ⋯ menu; afterwards it shows 已排除 and offers 恢复代理.
            if target is not None:
                page.get_by_placeholder("搜索 PID 或进程名称…").fill(TARGET_EXE.removesuffix(".exe"))
                page.wait_for_timeout(500)
                page.locator(f'[data-depth] span[title="{TARGET_EXE}"]').first.click(timeout=60000)
                page.wait_for_timeout(1000)
                menu = page.get_by_role("button", name="进程操作")
                menu.click(timeout=30000)
                item = page.get_by_role("menuitem", name=re.compile("此进程不走代理"))
                item.wait_for(timeout=10000)
                shot("network-process-exclude-menu-dark")
                item.click()
                header_badge = page.locator('[data-testid="excluded-badge"]')
                expect(header_badge.first).to_be_visible(timeout=15000)
                expect(page.locator('[data-testid="excluded-dot"]').first).to_be_visible(timeout=15000)
                page.wait_for_timeout(600)
                shot("network-process-excluded-dark")
                menu.click()
                page.get_by_role("menuitem", name="恢复代理").click(timeout=10000)
                expect(header_badge).to_have_count(0, timeout=15000)
                page.keyboard.press("Escape")
            page.get_by_placeholder("搜索 PID 或进程名称…").fill("")
            page.get_by_role("button", name=re.compile("^全部进程")).first.click()
            page.evaluate("document.querySelectorAll('*').forEach(e => { if (e.scrollLeft) e.scrollLeft = 0 })")

            tab("规则")
            page.get_by_text("Chrome via proxy").first.wait_for()
            shot("rules-dark")
            page.get_by_role("button", name="添加规则").click()
            page.get_by_text("自动规则编辑器", exact=True).wait_for()
            shot("rule-editor-new-dark")
            close_dialog()
            page.get_by_role("button", name="编辑规则").first.click()
            page.get_by_text("自动规则编辑器", exact=True).wait_for()
            shot("rule-editor-edit-dark")
            close_dialog()

            tab("代理")
            page.get_by_text("香港节点").first.wait_for()
            shot("proxies-dark")
            # Rows expand inline (test URL, last result, rules).
            page.get_by_text("香港节点").first.click()
            shot("proxies-expanded-dark")
            page.get_by_text("香港节点").first.click()
            page.get_by_role("button", name="新建代理组", exact=True).click()
            page.get_by_role("dialog").wait_for()
            shot("proxy-group-dialog-dark")
            close_dialog()

            tab("设置")
            page.get_by_role("switch", name="关闭窗口后保持后台运行", exact=True).wait_for()
            shot("settings-dark")
            page.get_by_role("button", name="查看日志", exact=True).click()
            page.get_by_role("dialog").wait_for()
            page.wait_for_timeout(1500)
            shot("log-viewer-dark")
            close_dialog()
            page.get_by_role("button", name="编辑", exact=True).click()
            page.locator(".cm-editor").wait_for(timeout=20000)
            shot("json-editor-dark")
            close_json_editor()

            set_dark(False)
            tab("网络")
            shot("network-light")
            if demo_procs:
                network_rules_view()
                shot("network-rules-light")
                page.get_by_placeholder("筛选地址或状态…").fill("")
            tab("规则")
            shot("rules-light")
            page.get_by_role("button", name="编辑规则").first.click()
            page.get_by_text("自动规则编辑器", exact=True).wait_for()
            shot("rule-editor-edit-light")
            close_dialog()
            tab("代理")
            shot("proxies-light")
            tab("设置")
            shot("settings-light")
            page.get_by_role("button", name="编辑", exact=True).click()
            page.locator(".cm-editor").wait_for(timeout=20000)
            shot("json-editor-light")
            close_json_editor()
            set_dark(True)
            tab("网络")

            if problems:
                print("FAIL: console/page errors:\n  " + "\n  ".join(problems))
            else:
                rc = 0
                print(f"PASS {len(shots)} screenshots, no console errors / page errors")

            # Close the window the way the title-bar X does; close_to_tray is
            # off in this config, so the app exits.
            close_requested = True
            try:
                page.evaluate("window.chrome.webview.postMessage('close')")
            except Exception as e:  # page goes away while evaluating
                print(f"(close evaluate: {e.__class__.__name__})")
            try:
                browser.close()
            except Exception:
                pass
    except Exception as e:  # noqa: BLE001
        problems.append(f"harness: {e!r}")
        print(f"FAIL harness: {e!r}")
        rc = 1
    finally:
        if target is not None and target.poll() is None:
            target.kill()
        for p in demo_procs:
            if p.poll() is None:
                p.kill()
        for p in demo_procs:
            try:
                p.wait(5)
            except subprocess.TimeoutExpired:
                pass
        for path in demo_probes.values():
            try:
                path.unlink(missing_ok=True)
            except OSError:
                pass
        socks.close()
        if not close_requested and proc.poll() is None:
            proc.terminate()
        try:
            code = proc.wait(20)
            print(f"proxyclaw.exe exited with code {code}")
            if close_requested and code != 0 and rc == 0:
                print("FAIL: non-zero exit code")
                rc = 1
        except subprocess.TimeoutExpired:
            print("FAIL: proxyclaw.exe did not exit within 20s after close; killing")
            dump_hung_process(proc.pid)
            proc.kill()
            rc = 1
        (out / "console.log").write_text("\n".join(console) + "\n", encoding="utf-8")
        log = exe.parent / "proxyclaw.log"
        if log.exists():
            shutil.copy2(log, out / "proxyclaw.log")
        shutil.rmtree(work, ignore_errors=True)
    return rc


def dump_hung_process(pid: int) -> None:
    """Full dump of a hung proxyclaw.exe into build/crash-dumps (CI prints
    every thread's stack from it). comsvcs.dll MiniDump needs an elevated
    shell, which the CI runner is."""
    dumps = pathlib.Path("build/crash-dumps")
    try:
        dumps.mkdir(parents=True, exist_ok=True)
        target = (dumps / f"proxyclaw-hang-{pid}.dmp").resolve()
        subprocess.run(["rundll32.exe", "C:\\Windows\\System32\\comsvcs.dll,", "MiniDump",
                        str(pid), str(target), "full"], timeout=60, check=False)
        print(f"hang dump: {target} exists={target.exists()}")
    except Exception as e:  # noqa: BLE001
        print(f"hang dump failed: {e!r}")


if __name__ == "__main__":
    sys.exit(main())
