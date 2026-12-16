# Troubleshooting

> **Languages**: [简体中文](TROUBLESHOOTING.md) · [English](TROUBLESHOOTING.en.md)

Ordered by how often users actually hit the issue, most common first.

---

## 1. Double-clicking does nothing / no UAC prompt / HTTP 404 in UI

**Symptom**: A black window flashes and disappears, nothing happens, or the UI shows `HTTP ERROR 404` / a blank page.

**Causes** (in order of likelihood):

1. **Not logged in as administrator**: ProxyClaw can't elevate via RunAs; the current Windows account itself needs admin privileges. Run `whoami /groups | findstr "S-1-5-32-544"` in a terminal to confirm.
2. **WebView2 Runtime not installed**: built into Windows 11 and recent Windows 10; download the [Evergreen Standalone Installer from Microsoft](https://developer.microsoft.com/microsoft-edge/webview2/) on stripped-down or offline systems. If window creation fails, a dialog shows the browser URL while the proxy keeps running until dismissed.
3. **Missing `frontend/dist` next to `proxyclaw.exe`**: extract the full portable zip — do not copy `proxyclaw.exe` alone. Since v0.18.1, non-ASCII / Unicode install paths (e.g. Chinese directories) are fully supported; if an older build returned 404 from a non-ASCII path, upgrade to v0.18.1+.
4. **UAC disabled by group policy**: check `Control Panel → User Accounts → Change User Account Control settings` (avoid "Never notify").

**To diagnose**: right-click `proxyclaw.exe` → "Run as administrator". If it still crashes immediately, check `Event Viewer → Windows Logs → Application` for the crashing module.

## 2. UI starts but proxy is not working

**Symptom**: UI is up and a rule is added, but the target app's traffic still goes direct.

**Walk through these checks in order**:

1. **Is the rule toggle ON?** New rules default to OFF — enable the switch on the Rules page.
2. **Does the SOCKS5 backend actually work?** Click the latency-test button on the proxy group:
   - **Connect failed**: the proxy is not listening on that `host:port`;
   - **SOCKS5 handshake / auth failed**: the upstream is not SOCKS5 or requires credentials — since v0.17, **SOCKS5 RFC 1929 username/password authentication** is supported (`user` / `password` fields in the proxy group editor; HTTP upstreams remain unsupported and return HTTP 400);
   - **Remote connect failed**: the proxy is reachable but cannot connect to the test URL.
3. **Process matched but traffic goes direct**:
   - Check the rule's `Protocol` (`TCP` / `UDP` / `Both`). Since v0.19, even TCP-only rules automatically proxy port-53 DNS (UDP:53 / TCP:53) for matched processes to prevent DNS leaks, while non-53 UDP follows the rule protocol.
   - Check private/loopback exclusions: `default_exclude_cidrs` keeps `127.0.0.0/8`, `10.0.0.0/8`, `172.16.0.0/12`, `192.168.0.0/16`, `169.254.0.0/16`, and local-scope IPv6 (`::1`, `fe80::/10`, `fc00::/7`) direct. Inspect the **Proxy · Rule** column in the Network view to see the exact per-connection decision reason.
4. **Short-lived processes (`git` / `curl` / `gh`) occasionally miss the proxy**: WinDivert mode enables TCP SYN parking (`tcp_syn_parking`) and UDP first-packet parking (`udp_first_packet`) by default. Check `tcp_syn_parking` and `decisions` in **Settings → Engine Status** or an exported diagnostics ZIP:
   - Growing `parking.released_by_watchdog` means decisions arrived after the watchdog deadline; switch `log_level` to `debug` and check `[TreeMgr] Sync-resolved` timings.
   - To rule out parking in compatibility testing, set `"tcp_syn_parking": { "enabled": false }` in `proxyclaw.json` and restart.
5. **IPv6 timeouts or direct fallback**: `ipv6.mode` defaults to `block` (non-local IPv6 flows from proxied processes receive an immediate RST/drop and `AAAA` queries get empty NODATA for fast IPv4 fallback). If your SOCKS5 proxy has IPv6 egress, switch `ipv6.mode` to `proxy` and run the group's IPv6 probe; groups without IPv6 egress automatically fall back to `block` for 5 minutes.

## 3. Hook mode (driverless mode) issues (v0.17+)

If loading the WinDivert kernel driver is not possible (anti-cheat software, enterprise driver policy, etc.), switch **Settings → Interception Mode** to **Hook** and restart — `WinDivert64.sys` is never loaded.

**Common symptoms & checks**:

1. **A process is skipped or not injected**: check the Hook skip-reason breakdown in **Settings → Engine Status** or the badge next to the process:
   - **Sandbox skipped (`restricted`)**: AppContainer, restricted-token (`IsTokenRestricted`), or low-integrity processes (some browser renderers, Store sandboxes, sandboxed CLI helpers), as well as processes whose token lacks read/execute ACL access to the ProxyClaw DLL path, are marked `restricted` and skipped for user-mode DLL injection;
   - **Signed-only skipped (`signed_only`)**: processes enforcing `ProcessSignaturePolicy` (Microsoft/Store-signed only) or PPL refuse unsigned DLLs;
   - **System console host (`System32\conhost.exe`)**: skipped cleanly since v0.19.2 (`system_host`) without counting as an error or appearing in `skip_reasons`;
   - **32-bit processes (WOW64)**: supported natively since v0.17 via `proxyclaw_hook32.dll` (make sure both `proxyclaw_hook64.dll` and `proxyclaw_hook32.dll` sit beside `proxyclaw.exe`);
   - **Injection failed (`failed` / `open_failed`)**: often caused by antivirus blocking `CreateRemoteThread` / `LoadLibraryW`; add the ProxyClaw folder to your AV exclusions and check `[HOOK] ... win32_error=...` in `proxyclaw.log` for the exact Win32 error code.
2. **Sandboxed CLI child processes marked `restricted` (e.g. Codex Windows Sandbox, v0.19.2+)**:
   - **Why**: when ProxyClaw sits in a **user-private directory** (such as Desktop `%USERPROFILE%\Desktop` or `Downloads`), its NTFS ACL typically grants read access only to your full user token, Administrators, and SYSTEM — denying read/execute access to a child process running with a restricted sandbox token. Since v0.19.2, ProxyClaw preflights target processes with `IsTokenRestricted` and an `AccessCheck` on `proxyclaw_hook64.dll` / `proxyclaw_hook32.dll`, marking unreadable installs as `restricted` upfront instead of failing remote `LoadLibraryW` (`ERROR_ACCESS_DENIED`).
   - **Fix**: if sandboxed CLI children require Hook DLL injection, place the portable ProxyClaw folder under a **world-readable path** (for example `D:\Tools\ProxyClaw`, or `C:\Program Files\ProxyClaw` if you also want logon autostart) so sandbox tokens are not blocked by private-folder ACLs. Note that strict sandboxes running with an active restricted token (`IsTokenRestricted`) or AppContainer isolation are still intentionally skipped as `restricted` in Hook mode (keeping their sockets direct); if strictly sandboxed CLI children must also be proxied, switch back to **WinDivert mode** (kernel/WFP interception requires no DLL injection).
3. **DNS resolution in Hook mode (v0.19+)**:
   - `getaddrinfo` / `GetAddrInfoW` / `GetAddrInfoExW` and direct UDP/TCP:53 from proxied processes are resolved to real IPs over `\\.\pipe\proxyclaw-hook-dns-v1` through that process's proxy group without touching Windows NIC DNS settings;
   - Single-label hosts, built-in LAN suffixes (`.local`, `.lan`, `.home.arpa`, `.internal`, `.localdomain`), and custom `dns.bypass_suffixes` bypass to local OS resolution;
   - If the upstream proxy is unreachable, proxied processes fail closed to prevent leaks; if the host exits or the pipe is unavailable, hooks fail open to the original Winsock resolver.

## 4. WinDivert64.sys locked when upgrading

**Symptom**: Extracting a new version's zip fails with "file in use, cannot replace `WinDivert64.sys`".

**Why**: The driver is a kernel service (`WinDivert`). After an abnormal exit, the service may remain registered and lock the file.

```mermaid
flowchart TD
    A[Extract fails: WinDivert64.sys is in use] --> B{Is proxyclaw.exe in Task Manager?}
    B -->|Yes| C[Quit ProxyClaw: tray menu Exit<br/>or End Task in Task Manager]
    C --> D[Retry extraction]
    D --> E{Success?}
    E -->|Yes| F[Done]
    E -->|No| G[Use the sc fallback]
    B -->|No| G
    G --> H[Run in admin PowerShell:<br/>sc.exe stop WinDivert<br/>sc.exe delete WinDivert]
    H --> I[Retry extraction]
    I --> F
```

Run in an **elevated PowerShell**:

```powershell
sc.exe stop WinDivert
sc.exe delete WinDivert
```

The explicit `.exe` suffix avoids colliding with PowerShell's `Set-Content` alias. `delete` only unregisters the service from SCM; it does not delete `WinDivert64.sys`.

## 5. DNS anti-pollution and resolution issues (v0.19 adapter-free architecture)

Since v0.19, ProxyClaw **never modifies Windows network adapter DNS settings** (no `127.0.0.2` NIC swap), eliminating crash residue and machine-wide DNS outages:

- **Per-process DNS (always on in both WinDivert & Hook modes)**: intercepts UDP:53 / TCP:53 (plus `getaddrinfo*` in Hook mode) for proxied processes and resolves via that process's proxy group against `dns.upstream_host:53` (default `8.8.8.8:53`, SOCKS5 UDP with automatic TCP fallback and TTL cache). Fails closed when the proxy is down to prevent leaks; exits cleanly back to direct on shutdown.
- **System-wide DNS anti-pollution (WinDivert opt-in toggle, default OFF)**: enabling **Settings → Network → System DNS Anti-Pollution** transparently intercepts Windows `Dnscache` UDP:53 via WinDivert without touching NIC DNS settings. Built-in LAN and custom `dns.bypass_suffixes` go directly to local DNS; **when the default proxy is unreachable, system DNS automatically fails open to local DNS** (Settings and Engine Status display a fallback badge and auto-recover once the proxy returns).
- **Intranet / corporate domains routed through proxy**: add suffixes (e.g. `corp.example, internal.net`) to `dns.bypass_suffixes` in **Settings → Network → System DNS Anti-Pollution**; takes effect immediately without restarting.
- **Upstream `8.8.8.8:53` unreachable**: change `dns.upstream_host` to `1.1.1.1` or another reachable IPv4 DNS server.
- **Leftover `127.0.0.2` from upgrading an older build (v0.18 or earlier)**: v0.19 still runs one-time startup recovery if a legacy `dns_state.json` exists. If the backup file was deleted manually, reset IPv4 DNS to "Obtain DNS server address automatically" in Windows Network Adapter Properties.

## 6. Reading logs & one-click diagnostics export (v0.18+)

- **Log file**: `proxyclaw.log` beside `proxyclaw.exe`. Switch **Settings → Log Level** to `debug` (live, no restart). Since v0.19.2, logs preserve raw UTF-8 paths and process names (no `\xHH` escapes), demote fast `<50 ms` `2xx` read-only polling GETs, sub-5 ms tree resolves, and post-transfer peer resets to `debug`, and fold repeated `Tree-inherited` bursts over a 60 s window so the 20,000-line diagnostics ZIP captures far longer real-world history.
- **Diagnostics ZIP**: click **Export Diagnostics** in **Settings → Engine Status** (`GET /api/diagnostics/export`) to download a single sanitized archive containing `summary.json` (runtime stats, DNS/Hook/resource-cap counters, process & connection summary), `config.sanitized.json` (SOCKS5 passwords automatically replaced with `[REDACTED]`), and recent logs.

**Common log keywords**:

| Keyword | Meaning | Usual cause |
|---|---|---|
| `WinDivertOpen failed` | Driver couldn't open | Not elevated, security software blocking driver, or try Hook mode |
| `socks5 handshake failed` / `auth failed` | Upstream SOCKS5 connect/auth failed | Wrong `host:port`, proxy stopped, or mismatched username/password |
| `bind 18080 failed` | Management API port in use | Another ProxyClaw instance or program already bound `:18080` |
| `ETW session creation failed` | Process monitor failed to start | Insufficient privileges or conflicting ETW session name |
| `Upstream proxy unreachable; system DNS failing open` | System DNS failed open to local DNS | Default proxy offline; local DNS took over cleanly until proxy recovers |

## 7. Filing an issue

Include:

1. The sanitized diagnostics ZIP from **Settings → Engine Status → Export Diagnostics** (switch `log_level` to `debug` and reproduce once first);
2. Windows version (`winver` build number) and interception mode (`windivert` / `hook`);
3. Exact reproduction steps and whether it reproduces reliably.

[File an issue on GitHub](https://github.com/906222304/proxyclaw/issues/new).

## 8. "Start after Windows login" cannot be turned on

**Symptom**: the toggle in Settings is disabled and warns that normal users can modify the folder, or an existing task shows an elevation-risk warning.

**Why**: autostart creates a scheduled task that launches ProxyClaw elevated **without a UAC prompt**. If an unelevated process can modify `proxyclaw.exe`, its DLLs, `frontend/dist`, or a parent directory, any program in your user session could escalate to Administrator at next logon. Autostart is allowed only when those paths are writable exclusively by `Administrators` / `SYSTEM` / `TrustedInstaller`.

**Fix**:
1. Move the entire ProxyClaw directory (as administrator) to `C:\Program Files\ProxyClaw`;
2. Launch from the new location and enable the toggle (toggle off and on again to recreate an older task).

## 9. `PROXYCLAW_DEV_URL` / `PROXYCLAW_API_TOKEN` / `WEBVIEW2_*` have no effect

Release builds ignore and strip these dev/test environment variables at startup because HKCU variables are writable by unelevated processes. Pass `--dev-hooks` on an **elevated** command line when developing or running test harnesses (`proxyclaw.exe --dev-hooks`). Debug builds always honour them.

## 10. Console mode

Without a window (console or debug console build), ProxyClaw keeps running until Ctrl+C or console close, then cleanly shuts down WinDivert (`Shutdown → join → Close`) or Hook mode before exiting.
