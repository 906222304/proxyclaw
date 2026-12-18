# ProxyClaw Architecture

Contributor-facing technical overview. For the end-user intro see [README.md](../README.md).

## Tech Stack

- **Language**: C++23 (concepts, C++20 coroutines for relay, `using enum`, fold expressions)
- **Build**: CMake + `vcpkg.json` manifest (header-only C++ libs) + SHA256-verified SDKs (`scripts/prepare_release_deps.py`) + `pyproject.toml` (Python test/build deps)
- **Core deps**: WinDivert (kernel traffic intercept), Microsoft Detours (optional user-mode x64 + x86 WOW64 hook DLLs), WebView2 (embedded browser UI)
- **Backend libs** (pinned via `vcpkg.json`): `quill` (logging), `nlohmann-json`, `cpp-httplib`, `asio` (standalone)
- **Frontend**: React 19 + TypeScript + Vite 7 + Tailwind CSS 4; TanStack Query (all server state: polling via `refetchInterval`, push writes into the cache), TanStack Virtual (process tree + network table), Radix primitives, CodeMirror 6 (JSON-only, lazy-loaded); out-of-tree generated `build/generated/frontend/version.ts` with tracked `version.fallback.ts`
- **IPC**: HTTP API for CRUD + WebView2 in-process PostMessage for backend → frontend push (replaces the previous SSE channel)
- **Config**: JSON (`proxyclaw.json`)
- **Target**: Windows 10 2004+ / 11 (UTF-8 `activeCodePage` manifest for arbitrary Unicode install paths), administrator privileges

## Project Structure

The codebase is organized as a four-layer architecture: **domain** → **application services** → **transport**, with a **projection** layer materializing strand state for HTTP responders and the WebView2 push channel. `clew::app` (`src/app.{hpp,cpp}`) is the single owner of the runtime object graph; `main.cpp` is the thin entry adapter (parse args, RAII guards for single-instance / debug console / Winsock, then construct + run the app).

```
src/
  main.cpp                       - thin entry: WinMain/main → run_app() → clew::app
  app.{hpp,cpp}                  - composition root, owns ~30 subsystem members,
                                    explicit shutdown order in dtor

  common/                        - cross-layer utilities
    api_context.hpp                  - DI aggregate of service refs passed to handlers
    api_exception.{hpp,cpp}          - api_error enum + api_exception (throwable across layers)
    bounded_backoff_cache.hpp        - LRU + exponential failure backoff store (icons)
    json_patch.hpp                   - apply_patch + field_binding template (whitelisted PATCH)
    process_tree_json.hpp            - shared process-tree → JSON serialization
    winsock_session.hpp              - RAII WSAStartup / WSACleanup
    single_instance_guard.hpp        - RAII single-instance mutex
    debug_console_session.hpp        - RAII AllocConsole / FreeConsole

  config/
    types.hpp                    - All data types: AutoRule, ProxyGroup, DnsConfig, ConfigV2
    config_manager.hpp           - JSON config persistence (proxyclaw.json) + legacy dns.mode migration
    config_change_tag.hpp        - observer dispatch tag enum
    config_store.{hpp,cpp}       - thin wrapper: mutate(fn, tag) + observer fanout

  domain/                        - strand-bound application kernel
    strand_bound.hpp                 - concept-constrained query/command template
    tree_change_receiver.hpp         - listener interface (on_tree_changed / on_process_exit)
    process_tree_manager.{hpp,cpp}   - owns flat_tree + rule_engine + ETW driver + process_info_cache + off-strand prefetch_live_chain

  services/                      - 10 application services (HTTP-facing logic)
    autostart_service / config_service / connection_service / diagnostics_service /
    group_service / icon_service / process_tree_service / rule_service /
    shell_service / stats_service

  projection/                    - state holders bridging domain → transport / UI
    process_projection.{hpp,cpp}     - tree_change_receiver: maintains atomic snapshot
                                       + pushes through frontend_push_sink with a
                                       100 ms strand-timer coalesce window for
                                       push_urgency::batched events
    connection_rows.{hpp,cpp}        - off-strand row/decision resolution and JSON builder
    config_push_bridge.{hpp,cpp}     - config_store observer → push auto_rule_changed

  transport/                     - HTTP API server + push channel interface
    http_api_server.{hpp,cpp}        - cpp-httplib server + 8-worker thread pool
    middleware.{hpp,cpp}             - Host/Origin/token auth + no-store headers
    route_def.hpp                    - {method, pattern, handler} descriptor + http_method enum
    route_registry.{hpp,cpp}         - dispatcher: 3-tier exception catch (UTF-8 replace) + per-request log (fast polling GETs at DEBUG)
    response_utils.{hpp,cpp}         - json body helpers (parse_json_body / write_json)
    frontend_push_sink.hpp           - push(event, json_body) interface; the
                                       projection layer calls it from any thread,
                                       webview_app marshals onto the UI thread
    handlers/                        - 9 thin route modules (one per resource group)

  core/                          - low-level infrastructure
    utf8_utils.hpp                   - Quill-free RFC 3629 UTF-8 validator, log printable check, CP_ACP/OEM fallback ensure_utf8 & error_code_message_utf8
    log.hpp                          - quill wrapper, PC_LOG_* macros, make_quill_backend_options (UTF-8 pass-through) + runtime set_log_level
    scoped_exit.hpp                  - unique_handle (Win32 HANDLE RAII) + scoped_exit<F>
    string_hash.hpp                  - transparent string_hash + string_map<V> alias
    latency_histogram.hpp            - lock-free log2 latency histogram for perf baselines (v0.18)
    port_tracker.hpp                 - atomic array[65536]: per local port, a four-state word {state|gen|pool idx} + timestamps + entry
    decision_log.hpp                 - per-connection decision record: bounded seqlock ring of 64-byte POD records + per-port index (v0.14)
    syn_parker.hpp                   - SYN parking: bounded packet pool + injector thread (release / watchdog sweep)
    windivert_socket.hpp             - TCP SOCKET SNIFF: CONNECT -> one published decision (proxied/direct), CLOSE -> slot cleanup
    windivert_network.hpp            - TCP NETWORK reflection: parks undecided SYNs, reflects proxied flows
    windivert_network_v6.hpp         - IPv6 TCP gate + reflection (ipv6.mode = block / proxy)
    dns_wire.hpp / dns_cache.hpp /
    dns_policy.hpp / dns_resolver.hpp - shared adapter-free SOCKS5 DNS engine (TTL LRU cache, UDP + TCP fallback, bypass policy, v0.19)
    dns_manager.hpp / system_dns_observer.hpp - transparent WinDivert Dnscache orchestration + legacy dns_state.json recovery
    system_dns.hpp                   - SCM Dnscache PID query + legacy dns_state.json restore helper
    dns_forwarder.hpp                - standalone loopback harness forwarder

  hook/                          - optional user-mode hook interception host (interception.mode = "hook")
    hook_protocol.hpp                - ABI-identical x86/x64 named-pipe wire format (control + UDP + DNS resolve_host)
    hook_pipe_client.hpp             - DLL-side CallNamedPipeW retry loop on ERROR_PIPE_BUSY within deadline
    hook_pipe_server.hpp             - templated overlapped pipe server (16-instance control + 16-instance DNS pipe)
    hook_mode.{hpp,cpp}              - off-strand PID/PSN prefetch + strand decision handler + DNS pipe + 1 s injection sweep + skip dedup
    hook_inject_tracker.hpp          - generation-tagged (pid, psn) injection tracker + skip/failure breakdown
    hook_injector.hpp                - x64 & WOW64 x86 injector (CreateRemoteThread + LoadLibraryW) + conhost/IsTokenRestricted/DLL AccessCheck guards
    hook_flow_table.hpp              - pending (family, src_port) -> destination flows
    hook_acceptor.hpp                - local IPv4/IPv6 TCP relay listeners
    hook_udp_relay.hpp               - local loopback UDP relay for hooked processes (v0.17) + UDP:53 DnsResolver routing (v0.19)

  hook_dll/                      - injected x64 & x86 DLLs (proxyclaw_hook64.dll / proxyclaw_hook32.dll, Microsoft Detours)
    hook_dll.cpp / hook_dll*.def     - hooks TCP (connect/WSAConnect/ConnectEx/getpeername/closesocket),
                                       UDP (sendto/WSASendTo/WSASend/recvfrom/WSARecvFrom),
                                       DNS (getaddrinfo/GetAddrInfoW/GetAddrInfoExW + FreeAddrInfo*),
                                       and child inheritance (CreateProcessInternalW)

  process/                       - process discovery + tree
    flat_tree.hpp                    - vector<process_entry> + LC-RS indices, O(1) PID lookup
    process_info_cache.hpp           - bounded (pid, psn) metadata cache (image path, cmdline, PFN, v0.18)
    etw_consumer.hpp                 - ETW real-time ProcessStart / ProcessStop consumer
    tcp_table.hpp / udp_table.hpp    - OS connection table queries

  rules/                         - auto-rule matching + traffic filtering
    rule_engine_v3.hpp               - flat_tree flag-based engine + 60 s Tree-inherited burst suppression, no mutex
    rule_conflict.hpp                - std-only: winner + shadowed rule ids for one process (v0.14 #4)
    traffic_filter.hpp               - CIDR / port destination filter (IPv4 + IPv6)
    policy_table.hpp                 - immutable dst-exclude table, published on
                                       config change; UDP workers read it lock-free

  proxy/                         - TCP relay
    acceptor.hpp                     - Asio TCP acceptor, spawns relay coroutines (with explicit connection cap)
    relay.hpp                        - C++20 coroutine bidirectional pipe (shared peer_closing + RST log classification) + SOCKS5 handshake + TCP:53 rewrite
    socks5_async.hpp / socks5_auth.hpp - Async SOCKS5 handshake coroutine + RFC 1929 username/password auth (v0.17)
    ipv6_egress.hpp                  - per-group IPv6 egress failure tracking (5 min IPv4 fallback)

  udp/                           - UDP relay (mirrors TCP, per-app-port sessions)
    windivert_socket_udp.hpp / windivert_network_udp.hpp
    udp_port_tracker.hpp / udp_session_table.hpp / udp_relay.hpp
    udp_flow.hpp                     - per-datagram handoff type, peer set, queue limits
    udp_first_packet.hpp             - first-packet parking (datagrams of undecided ports)
    socks5_udp_manager.hpp / socks5_udp_session.hpp / socks5_udp_codec.hpp

  api/
    icon_cache.hpp                   - GDI+ icon extraction + PNG cache keyed by full path (from pid, name fallback; LRU 512, failure backoff)

  ui/
    webview_app.hpp                  - Frameless WebView2 host + tray; WndProc dispatcher

frontend/                            - React 19 + TypeScript (built static files served by cpp-httplib)
tests/
  test_*.cpp, log_tail_test.cpp      - native unit tests registered in CTest (see CMakeLists.txt)
  proxy_health_harness.cpp,
  dns_forwarder_harness.cpp          - loopback integration hosts, driven by run_proxy_health_tests.py
                                       and run_dns_network_tests.py in CI
  hook32_probe.cpp                   - 32-bit WOW64 e2e probe (TCP/UDP/getaddrinfo/GetAddrInfoExW)
  e2e_rule_policy.py                 - real-WinDivert rule / IPv6 / UDP / per-process DNS / speed-test e2e (CI, admin)
  e2e_hook_mode.py                   - real hook-mode DLL injection e2e (x64 + WOW64 x86 + UDP + getaddrinfo, CI, admin)
  e2e_api_test.py                    - management API e2e against the packaged exe (CI, admin):
                                       stats/tables, icon 200/204/400, rule + group CRUD, exit routing
                                       of fresh probe processes, hijack/batch notify, config observers,
                                       DNS proxy round trip. --exe launches proxyclaw with a recording
                                       SOCKS5 server; without it, attaches to a running instance
  shutdown_stress.py                 - 24-round close-while-proxying stress test (CI, admin)
  api_token.py                       - shared PROXYCLAW_API_TOKEN for the Python harnesses
  stress_backend.py                  - backend stress + measurement; --ci is the bounded CI smoke
                                       (ETW churn, hijack cycling, concurrent GETs, proxyclaw RSS /
                                       handles); fails on errors or a crash, never on numbers.
                                       Summary uploaded as the `stress-summary` artifact
  stress_etw.py                      - ETW process-churn driver (no admin), spawned by stress_backend
  ui_webview2_screenshots.py         - packaged app in a real WebView2 window, screenshots over CDP (CI)
  network_fakes/ dns_fakes/ projection_fakes/ - header fakes for the unit tests
scripts/
  verify.py                          - one-shot: frontend lint/typecheck/tests/build + cpp build + ctest +
                                       layering/packaging checks + loopback harnesses + real WinDivert/Hook/API e2e (admin)
assets/
  proxyclaw.png / proxyclaw.ico /
  proxyclaw.rc / proxyclaw.manifest  - compile-time only: embedded Windows icon and UAC/DPI manifest (excluded from portable ZIP)
```

## Key Architectural Decisions

### Core runtime: single io_context + strand

- One `asio::io_context` with configurable worker threads (`io_threads`, default `hardware_concurrency() / 2`)
- One shared `strand` serializes all process tree + rule engine mutations (zero mutex in hot path)
- ETW events, process start/stop, rule changes all dispatched through the strand

### Process tree: ETW + NtQuery snapshot + Flat Tree

- Real-time ETW `ProcessStart` / `ProcessStop` instead of polling
- `NtQuerySystemInformation` provides the initial full tree; ETW maintains it incrementally
- `process_tree_manager` orchestrates: ETW + NtQuery + Flat Tree + Rule Engine

### Flat Tree with LC-RS (Left-Child Right-Sibling)

- `flat_tree.hpp`: `std::vector<process_entry>` + `std::unordered_map<DWORD, uint32_t>` side map
- Each entry stores `{pid, parent_pid, psn, create_time, name_u8[780], parent_index, first_child_index, next_sibling_index, flags, group_id, cmdline_cache}`
- O(1) lookup by PID via side map, O(subtree) traversal via LC-RS indices
- `flags` field stores hijack state directly on the entry (no separate map)
- `group_id` field stores proxy group assignment (read by SOCKET layer in hot path)
- Tombstone + compact: dead entries marked, auto-compacted when tombstones > 20% alive

### Backend → frontend push: WebView2 PostMessage

Replaces the earlier SSE / `EventSource` channel. Push events flow:

1. A domain mutation (ETW process start/stop, manual hijack, rule reload) calls
   `process_tree_manager::notify_tree_changed(urgency)` on the strand.
2. `process_projection::on_tree_changed` rebuilds the atomic snapshot and
   pushes immediately for `push_urgency::immediate` (user actions), or coalesces
   background ETW (`push_urgency::batched`) inside a 100 ms strand timer (default ON;
   see "Coalescing" below).
3. Projection calls `frontend_push_sink::push("process_update", json)`.
4. `webview_app::push` allocates a `push_payload` and posts a custom
   `WM_PUSH_TO_FRONTEND` to the UI thread, so cross-thread marshalling is
   explicit across HTTP workers, ETW threads, and the strand.
5. The UI-thread WndProc takes ownership, builds `{event, data}`, and calls
   `ICoreWebView2::PostWebMessageAsJson`.
6. Frontend's `notify.ts` listens on `chrome.webview` `message` events and
   writes the TanStack Query cache (`setQueryData` for `process_update` and
   `dns_status`, `invalidateQueries` for `auto_rule_changed`); components read it through
   `useQuery`.
7. Initial sync: when the frontend mounts (or when visibility transitions
   from hidden back to visible) it posts `{type: 'ready'}` back through
   `chrome.webview.postMessage`. The host invokes
   `process_projection::replay_to_frontend` to re-push the latest snapshot.

Why this transport:

- **In-process IPC**: no HTTP socket, no chunked SSE byte stream — V8's main
  thread is no longer busy parsing the push channel while it is also rendering.
- **No browser connection-limit interference**: HTTP/1.1 caps per-host
  connections (Chromium's default is 6); a long-lived SSE stream permanently
  occupied one of those slots, so bursts of concurrent CRUD calls had one
  fewer slot available. In-process IPC is independent of that pool entirely.
- **Simpler shutdown**: a single window message in flight at most, no
  long-lived HTTP connection to drain.

`/api/processes` (the snapshot endpoint that frontends used to poll) was
removed because the snapshot now arrives inside every `process_update` push;
nothing on the frontend needs to fetch the full tree any more. `/api/processes/:pid`
and `/api/processes/:pid/detail` are kept because they answer single-record
questions that the push channel does not duplicate.

#### Coalescing — compile switch `PROXYCLAW_PROJECTION_COALESCE`, ON since v0.10

A 100 ms refresh-coalesce window for `batched` urgency: the refresh happens
**inside** the timer callback, not per event, so a burst of hundreds of ETW
events collapses to a single refresh + push at the end of the window.
`immediate` urgency (user-driven: hijack, rules, exclusions) bypasses the
timer regardless. Since v0.10 **all** ETW-driven changes are `batched`,
including `etw_start` (it used to be `immediate`).

Why it is no longer optional: with SYN parking, CONNECT decisions run on the
same strand, and a decision that waits more than the parking watchdog (20 ms)
lets a connection go direct. ETW delivers a spawn loop's starts and stops
1–2 s later as one burst; measured, that burst of per-event refreshes
(~0.8 ms each for ~450 processes) held a decision past the watchdog once in
100 fresh connections. The trade-off — a new process shows up in the tree
up to 100 ms later — is not perceptible. The option is kept for
experiments (`cmake -DPROXYCLAW_PROJECTION_COALESCE=OFF`) but `CMakePresets.json`
pins it ON; an old `build/` cache keeps whatever it had, so reconfigure via
the preset.

### Visibility gate — minimize / tray drops backend work

When the WebView2 host is hidden (window minimized or in the tray), the
backend stops doing tree-snapshot work entirely. Implementation:

1. `webview_app::set_visible(bool)` is the single chokepoint. It's called
   from `WM_SIZE` (SIZE_MINIMIZED → false, SIZE_RESTORED / SIZE_MAXIMIZED →
   true), `on_close` close-to-tray (false), and `restore_window` (true).
   It toggles `ICoreWebView2Controller::IsVisible` (so `document.visibilityState`
   in the embedded page tracks reality) and fires a registered
   `on_visibility_change_` callback. Idempotent — repeated calls with the
   same state are no-ops, which matters for `WM_SIZE` chatter.
2. `app::wire_observers` wires the callback to
   `process_projection::set_frontend_visible(bool)`, which stores into a
   `std::atomic<bool> frontend_visible_` (relaxed memory order — this is
   a hint, not a strict barrier).
3. `process_projection::on_tree_changed` checks the flag at the very top
   and early-returns when hidden. No `refresh_snapshot`, no PostMessage,
   no V8 wake-up. The strand is free to serve other work (in practice
   there's nothing else to serve while the user has the window away).
4. The frontend mirrors the gate on the client side: the polled endpoints
   (`/api/stats`, `/api/connections`, `/api/logs`) are TanStack Query
   queries with `refetchInterval` and `refetchIntervalInBackground: false`,
   so they pause while `document.visibilityState` is `hidden` and refetch
   once on restore (`frontend/src/api/queries.ts`).
5. When the host returns to visible, `set_visible(true)` does NOT replay
   automatically — instead, the frontend's `visibilitychange` handler
   re-posts `{type: 'ready'}`, which drives the existing replay path
   (`process_projection::replay_to_frontend`). The frontend gets a full
   fresh snapshot in one shot.

Net effect (measured under sustained 270 ETW events/sec at tree=1200):
strand utilisation 48% visible → 0.0% hidden, hijack wait_us tail 940 ms →
92 µs (any user CRUD waiting in the queue still completes; just nothing
new piling up). See the v0.8.9 release notes on GitHub.

### Autostart on logon (Task Scheduler, v0.9.0)

Settings → "Start ProxyClaw at logon" registers a Windows Task Scheduler entry that launches proxyclaw.exe at user login with the user's elevated token. The naive registry approach (`HKCU\Software\Microsoft\Windows\CurrentVersion\Run`) would prompt UAC every login, since proxyclaw.exe needs admin for WinDivert and `SetInterfaceDnsSettings`. Task Scheduler with `/RL HIGHEST` skips the prompt.

- **`src/services/autostart_service.{hpp,cpp}`** — stateless static API (`query()` / `set(enabled, start_minimized)`). Since v0.19.2, `query()` and `set(false, ...)` take a sub-millisecond (<1 ms) Task Scheduler COM fast path (`CLSID_TaskScheduler`, `ITaskFolder::GetTask` / `DeleteTask` using custom RAII `com_init_guard`/`com_ptr`/`scoped_bstr` helpers without `<comdef.h>`/`_bstr_t`) to inspect XML or remove `ProxyClawAutoStart` with zero subprocess overhead. Task creation (`set(true, ...)`) and unexpected COM failures fall back to `schtasks.exe` (system32 absolute path, not PATH-dependent), draining stdout + stderr via anonymous pipes on parallel `std::jthread`s, decoding OEM/ACP output to UTF-8 via `utf8_utils.hpp` (`GetOEMCP()` + `FormatMessageW`, recognizing localized Chinese "找不到"/"不存在" alongside English), and quoting arguments via `quote_win_arg`. State lives in the OS, not in `proxyclaw.json` — `query()` reads fresh from Task Scheduler on every call so manual edits via `taskschd.msc` are reflected immediately in the UI.
- **`src/transport/handlers/autostart_handlers.cpp`** — `GET /api/autostart` returns `{enabled, start_minimized, location_trusted, location_issue, task_command, task_matches_exe, task_trusted, task_issue}`; `PUT /api/autostart` writes through to `autostart_service::set` and re-queries. No `api_context` dependency (mirrors `shell_service`).
- **Install-location gate (v0.13.1)** — an elevated logon task is a silent elevation path for whoever can modify what it launches. `set(true, …)` therefore refuses (409, `details.code = "unsafe_install_location"`, plus `path` / `reason`) unless `core/path_trust.hpp::check_install_dir(exe_dir)` passes: the exe directory, every regular file directly in it (exe, `WinDivert.dll`, `WinDivert64.sys`, config, ...) and `frontend/` recursively must be owned by and only writable by Administrators / SYSTEM / TrustedInstaller (owner + DACL walk; inherit-only ACEs skipped, deny ACEs ignored, object ACEs with write bits count as untrusted, NULL DACL / unreadable descriptor / UNC path = untrusted), and no ancestor directory may grant anyone else `FILE_DELETE_CHILD`, `DELETE`, `WRITE_DAC`, `WRITE_OWNER` or `GENERIC_ALL` (which would allow swapping the folder; "create subfolder" on `C:\` is fine). `query()` runs the same check for the current exe and for the exe the existing task launches (parsed from `schtasks /Query /XML` `<Command>`), so a task registered by an older version from e.g. `Downloads` is reported (`task_trusted=false`, settings banner, startup log warning) rather than silently kept. It is not deleted automatically.
- **DLL search order (v0.13.1)** — `main.cpp` calls `SetDefaultDllDirectories(LOAD_LIBRARY_SEARCH_SYSTEM32)` before anything else, so a later `LoadLibrary("name.dll")` (shell, COM, WebView2 helpers) can no longer pick up a DLL planted next to the exe. ProxyClaw loads no app-local DLL by name at runtime: `WinDivert.dll` (and `WebView2Loader.dll` when not linked statically) are import-table dependencies resolved before `main()`, which this call cannot affect — the install-location gate covers those.
- **`webview_app::start_minimized_`** — when set (via `--minimized` CLI arg or `app::create_gui` from `cli_options`), the host window goes through `SW_HIDE` instead of `SW_SHOW` (cleaner than `SW_MINIMIZE` — no taskbar flash). Once the WebView2 controller is created (asynchronously, in a callback), `IsVisible` is set to `FALSE` so `process_projection`'s `frontend_visible` gate (Visibility gate above) matches reality from `t=0` and no work piles up.
- **Task command line**: `"<exe-abs-path>" --config "<exe-dir>/proxyclaw.json"` plus `--minimized` if the sub-toggle is on. `--config` is pinned even though `exe_directory() / "proxyclaw.json"` is the default — explicit pinning self-documents the autostart contract in the task entry.

### Frontend HTTP CRUD: empty `body: ''` on DELETE

This is independent of the push-transport switch above — they were two
separate problems that happened to ship in the same release.

cpp-httplib (observed on v0.31; the build now pins v0.20.0) treats DELETE the same
as POST/PUT/PATCH: `expect_content()` returns true and the server's
`read_content_core` enters an `MSG_PEEK` block whenever the request has neither
`Content-Length` nor chunked `Transfer-Encoding`. With the default 100 MB
`payload_max_length` and 5 s `read_timeout_sec`, that peek waits the full
read timeout before the handler is even dispatched — even if the handler
reads no body. Browser `fetch` DELETE without an explicit body sends no
`Content-Length`, so an Unhack click stalled for ~5 s server-side before any
of our code ran.

The fix is on the client side. `frontend/src/api/client.ts` always passes
`body: ''` for DELETE-shaped CRUD calls (`unhijackProcess`, `deleteAutoRule`,
`unexcludePid`, `deleteProxyGroup`). The browser then emits
`Content-Length: 0`, cpp-httplib takes the fast path in `read_content` (length
0 → return immediately), and the handler runs in <2 ms. The server-side
alternative (`set_payload_max_length(SIZE_MAX)`) was avoided because it opens
the server to unbounded payload allocations; a one-line client change is the
proportional fix.

### WinDivert dual-layer

- **SOCKET SNIFF layer** (`windivert_socket.hpp`): observes `connect()` and `close()` events (filter `outbound and !loopback and tcp and (event == CONNECT or event == CLOSE)`). For every CONNECT it publishes exactly one decision into `PortTracker[local_port]`: `proxied(group)` or `direct`. Unknown PIDs (younger than the ~1–2 s ETW delivery) are resolved on the spot by `process_tree_manager::resolve_pid_now` (ancestor walk + insert with the real PSN, so the late ETW START is an idempotent no-op). Handler runs on the strand. IPv6 is out of the decision path (v0.13.1): an event on the IPv6 layer whose remote is not IPv4-mapped is counted (`ipv6_unmanaged`) and ignored — no decision is published and its CLOSE does not touch the IPv4 slot of the same port number. Previously its low 32 bits were evaluated as an IPv4 destination. Since v0.14.1 such a CONNECT gets an IPv6 verdict instead (`decide_v6`): `block` when the process is proxied, its rule covers TCP and the destination port, the remote is not local-scope and `ipv6.mode` is `block` (`proxy` instead when the mode is `proxy` and the IPv6 acceptor is up); otherwise `allow`. The verdict goes to the IPv6 SYN gate (below), never to `PortTracker`.
- **IPv6 SYN gate** (`windivert_network_v6.hpp`, `ipv6_gate.hpp`, v0.14.1): filter `ipv6 and outbound and !loopback and tcp and tcp.Syn and !tcp.Ack`, one worker. A SYN whose port has a fresh verdict (2 s TTL, cleared on CLOSE) is re-injected (`allow`) or answered with an inbound RST|ACK and dropped (`block`), so `connect()` fails at once and the application falls back to IPv4. An undecided SYN is parked (`udp_first_packet_parker`) until the verdict arrives, or released after 20 ms by a watchdog (fail open). With `ipv6.mode` = `proxy` (v0.14.1) the verdict can also be `proxy`: the handle then diverts all outbound IPv6 TCP plus the `[::1]` acceptor's replies, reflects the flow's packets to a second local acceptor on `[::1]` (flows in `ipv6_flow_table.hpp`) and restores the replies, and the relay sends a SOCKS5 CONNECT with ATYP 4. Since v0.14.2, when a group's proxy cannot reach IPv6 (`ipv6_egress.hpp`: REP 0x08 once, or 0x01/0x03/0x04 twice in a row, or a failed `test-ipv6` probe), the SOCKET layer gives that group's IPv6 flows `block` instead for 5 minutes (reason `ipv6_no_egress`) and the UDP NETWORK layer drops its IPv6 datagrams, so applications fall back to IPv4; a successful IPv6 CONNECT or a changed group endpoint clears it.
- **NETWORK redirect layer** (`windivert_network.hpp`, `tcp_redirect.hpp`): filter `ip and outbound and tcp and (!loopback or tcp.SrcPort == redirect_port)` (IPv4 only; IPv6 TCP has its own handle, see the IPv6 SYN gate above), opened in divert mode (`flags = 0`). A proxied packet is handed to the local acceptor as `AppIP:AppPort -> AppIP:redirect_port`, injected outbound. Only acceptor replies enter the loopback branch; they are restored to `OriginalRemoteIP:OriginalRemotePort -> AppIP:AppPort` and injected inbound on the saved original interface. This avoids fabricating an inbound public-peer stream at the acceptor, which can be aborted by Windows stream filters on physical adapters. Initial undecided SYNs remain **parked**, and both the injector and live workers use the same transformation. Two dedicated blocking worker threads.
- WinDivert's layer split is the reason for both layers: NETWORK can block/inject but has no PID; SOCKET has the PID but cannot touch packets. The local port is the only key they share.

### Hook interception mode (`interception.mode = "hook"`)

An alternative to the WinDivert layers, chosen at startup (`src/hook/`, `src/hook_dll/`). None of the WinDivert handles is opened.

- **`proxyclaw_hook64.dll` (x64) & `proxyclaw_hook32.dll` (x86 / WOW64, v0.17)** built from the same Microsoft Detours source patch:
  - **TCP**: `ws2_32!connect`, `WSAConnect`, `ConnectEx` (detoured in place via `WSAIoctl`, covering cached pointers), `getpeername`, `closesocket`;
  - **UDP (v0.17)**: `sendto`, `WSASendTo`, `WSASend`, `recvfrom`, `WSARecvFrom` redirected through the host's local loopback `hook::udp_relay` (per-app-port SOCKS5 UDP ASSOCIATE sessions, and since v0.19 port-53 DNS datagrams routed directly through `DnsResolver`);
  - **DNS real-IP resolution (v0.19)**: `getaddrinfo`, `GetAddrInfoW`, `GetAddrInfoExW`, and `freeaddrinfo` / `FreeAddrInfoW` / `FreeAddrInfoExW` / `FreeAddrInfoEx` (in an isolated Detours transaction with pointer deduplication for MSVC `/OPT:ICF`) resolved via the dedicated named pipe `\\.\pipe\proxyclaw-hook-dns-v1` (16-thread server, ABI-identical x86/x64 `dns_request` / `dns_reply`) using the process's proxy group and shared `DnsResolver` TTL cache; bypass suffixes stay on OS resolution, upstream outages fail closed to prevent leaks, and host-offline/pipe errors fail open;
  - **Child inheritance**: `kernelbase!CreateProcessInternalW` creates child processes suspended, skips restricted/signed-only targets and trusted `System32\conhost.exe` / `SysWOW64\conhost.exe` hosts (`process_is_system_console_host`) early, queries the host (`msg_type::child`) so the child is inserted into the tree, and injects the matching x64 or x86 DLL via `DetourUpdateProcessWithDll` (or `DetourProcessViaHelperW` cross-arch) before resuming.
- Per TCP connect / UDP bind / DNS request the DLL calls `call_pipe_with_retry` (`hook_pipe_client.hpp`) over `\\.\pipe\proxyclaw-hook-v1` (16 overlapped control instances, `kControlPipeThreads = 16`, `1000 ms` deadline) or `\\.\pipe\proxyclaw-hook-dns-v1` (`6000 ms` deadline), retrying `ERROR_PIPE_BUSY` via `WaitNamedPipeW` within the deadline and breaking immediately on non-busy errors. The host (`hook::pipe_server`) takes the PID from `GetNamedPipeClientProcessId`, prefetches live PSNs and unknown ancestor chains (`process_tree_manager::prefetch_live_chain`) on the pipe thread so `resolve_pid_now` performs zero blocking `OpenProcess` calls on `strand_`, and decides with the same tree, rules and IPv6 mode as `windivert_socket::decide`. For `proxy` it publishes `(family, source port) → destination, group` in `hook::flow_table` before replying; the DLL then connects to `hook::acceptor` (127.0.0.1 / [::1]), which takes the flow and runs `relay_through_proxy`. On timeout, missing pipe, or error, the original call runs unchanged.
- Getting the DLL in: a 1 s strand sweep hands the live proxied `(pid, psn)` set (and cached process names) to an injector thread (`CreateRemoteThread` + `LoadLibraryW`, selecting `proxyclaw_hook32.dll` for WOW64 targets via `IsWow64Process2`).
- Skipped & reported in `/api/stats` (`interception.hook.skip_reasons`, v0.17, exact 5 keys):
  - Trusted system console hosts (`System32\conhost.exe` / `SysWOW64\conhost.exe`, v0.19.2) are tracked as internal `system_host` and skipped quietly at `DEBUG` without counting in `skip_reasons` or UI warning badges;
  - AppContainer, below-medium integrity, `IsTokenRestricted` sandboxes, and targets whose duplicated token fails `AccessCheck` (`FILE_READ_DATA | FILE_EXECUTE`) against the DLL path (`process_can_access_dll`, catching restricted CLI sandboxes like Codex Windows Sandbox when ProxyClaw resides in a user-private folder such as Desktop) are marked `restricted` upfront;
  - Microsoft/Store-signed-only mitigation (`signed_only`), `OpenProcess` failure (`open_failed`), and injection failure (`failed`).
  - `[HOOK]` logs enrich outcomes with process names and `win32_error` on failures, while deduplicating repeated `wow64`/`restricted`/`signed_only` skip logs per `(proc_name, result)` (first `INFO`, subsequent `DEBUG`, capped at 256 entries).
- Decision records are written as for the driver path, so the network view keeps its reasons.

### TCP SYN parking (v0.10)

Why: the kernel emits the SOCKET CONNECT event *before* the SYN (0 violations in 58, lead p50 17.6 µs), but our SOCKET and NETWORK pipelines are two independent async paths of comparable latency. Before parking, the NETWORK worker released a SYN whose port had no decision yet — which for a freshly spawned process (git, curl, gh: connect ~150 ms after birth, ETW announces it 1–2 s later) was *every* first connection. Measured interception rate for fresh `git ls-remote`: **0/30**. The original design record and PoC measurements were kept outside this repository.

How:

1. NETWORK worker sees an outbound `SYN && !ACK` whose slot has no usable decision → copies packet + `WINDIVERT_ADDRESS` into a bounded pool (`syn_parker.hpp`, 256 × 2 KB) and CASes the slot `empty → pending(gen, idx)`. The worker keeps receiving; nothing blocks.
2. SOCKET handler (strand) decides and calls `PortTracker::publish`. If the slot is `pending`, the CAS `pending → proxied|direct` transfers ownership of the pool index to the strand, which hands it to the **injector thread**.
3. Injector copies the packet out, frees the pool slot, then sends: verbatim for `direct`, reflected for `proxied`. (`WinDivertSend` is 47–190 µs; the strand only publishes.)
4. **Watchdog**: the injector wakes every 1 ms (`CreateWaitableTimerEx` + `CREATE_WAITABLE_TIMER_HIGH_RESOLUTION`; a plain 1 ms wait is quantised to the 15.6 ms tick) and releases anything parked longer than `watchdog_ms` (20, cap 50) unchanged, pinning the port `abandoned` with the SYN's kernel timestamp. A decision that arrives later for that flow is **rejected** (`late_rejected`) rather than applied mid-flow — reflecting an established direct connection is exactly the breakage this removes. Normal park times are < 1 ms; 4.7 ms was the worst seen under a 300-connection burst with zero watchdog fires.

Rules that keep it correct (numbers are the design-record item ids):

- **Four states** `empty / pending / proxied / direct / abandoned` packed as `{state:8 | gen:24 | idx:32}` in one atomic word; every transition is a CAS, the CAS winner owns the pool index (17, 18, 22). Strand does all publishes and clears; workers only `empty → pending`; the watchdog only `pending → abandoned`.
- **Kernel-timestamp TTL** (21): a SYN acts on a slot's decision only if `SYN.Timestamp − slot.connect_ts ≤ 10 ms` (same QPC clock at both layers); older is treated as empty and parks. One exception: the worker records the ISN of each SYN it handles, and a later SYN with the **same ISN** on the same port is that connection retransmitting (RTO ≥ 1 s, so always past the TTL) — it acts on the held state at once (`retransmit_passed`) instead of parking for T and inflating `released_by_watchdog`. A different ISN on the same port is a new connection and takes the park path; Windows randomises the ISN per connection, so the exception cannot swallow a real new flow.
- **Every CONNECT publishes** (2): resolve failure, not-proxied, CIDR-excluded all publish `direct`. So `pending` has one cause: the event never arrived.
- **Phantom CONNECT** (24): each re-injected SYN produces a second CONNECT for the same flow (`ProcessId = 4`, ~60–880 µs later). `PortTracker::is_echo` (same remote, decision younger than the TTL) drops it before any tree lookup.
- **CLOSE fires at `closesocket()`** (25), before the wire is done. CLOSE clears `direct` / `abandoned` / `pending` (parked SYN dropped, pool slot returned); `proxied` slots are cleared only by relay teardown, which posts `clear_if(port, connect_ts)` to the strand (23) — an unconditional off-strand clear could wipe a newer flow that reused the port after a passive close.
- **Never proxy self** (10): the SOCKET filter no longer excludes our PID (an unobserved self connection would park for the whole watchdog); instead `windivert_socket::decide` returns `direct` for `GetCurrentProcessId()` before consulting any rule, so `*.exe`-style rules cannot loop upstream connections. Only matters for non-loopback proxies — with a `127.0.0.1` proxy `!loopback` already keeps self out.
- **Pool full → pass + pin** (8), never evict; a duplicate SYN while `pending` is dropped without allocating (19). The leak signal is `pool_in_use` not returning to 0 between bursts (12).
- **Kill switch** `tcp_syn_parking.enabled = false` (14): no pool, no injector thread, no synchronous PID resolve, SOCKET publishes only `proxied`, NETWORK passes every undecided SYN — the pre-v0.10 code paths, for when the new code itself is what broke. Resolve and parking are a pair: resolve without parking publishes the decision ~100 µs after the SYN left, mid-flow, and the NETWORK layer then reflects an established direct connection (measured: 20/20 TLS timeouts). Startup-only; logged as `[SYN-PARK] enabled/disabled`.
- **PID recycling at connect time**: ETW STOP is delivered as late as START, so a spawn loop hands a new process a PID whose dead predecessor is still in the tree (seen 1 in 30). `resolve_pid_now` therefore verifies every known PID against the live PSN (one `OpenProcess` + `NtQueryInformationProcess`, ~10–30 µs) and re-resolves on mismatch; the insert tombstones the stale entry and the late STOP becomes a no-op.
- **UDP** (11): per-packet policy table since v0.9.5; since v0.11 the first datagrams of an undecided port are parked too (see "UDP interception").
- Build: `PROXYCLAW_PROJECTION_COALESCE` is now ON (option default + `CMakePresets.json`). `resolve_pid_now` triggers a tree change on the strand; without coalescing that is an immediate full refresh + ~35 KB serialize, which would hold the next CONNECT decisions past the watchdog. If you reuse an old `build/` cache, reconfigure via the preset.

Counters (`GET /api/stats` → `tcp_syn_parking`, and a `[SYN-PARK]` INFO line every 60 s when they change): `parking.released_by_watchdog` and `socket.late_rejected_proxied` are the two that mean "proxy missed a flow"; `parking.pool_in_use` must drop back to 0; `gen_mismatch`, `oversize`, `send_failures` must stay 0.

### PortTracker

- `std::array<TrackerSlot, 65536>`, each slot one 64-byte line: `atomic<uint64_t> word` (state / generation / pool index) + `connect_ts` (kernel timestamp of the CONNECT) + `pinned_ts` (kernel timestamp of the SYN the watchdog released) + `TrackerEntry{remote_addr, remote_port, group_id}` (~4 MB heap)
- `alignas(64)` per slot to avoid false sharing; `TrackerEntry` must stay trivially copyable (static_assert — PR #1's shared_ptr-in-slot was UB)
- Auxiliary fields are written before the release-CAS and read after an acquire load; each state reads only its own aux fields, so a writer that loses its CAS clobbers nothing that matters
- `proxied` entries persist for the connection lifetime and are cleared by the relay via `clear_if` on the strand; `direct` / `abandoned` by the SOCKET CLOSE event; the TTL covers whatever both miss

### Per-connection decision record (v0.14)

`core/decision_log.hpp`. Every verdict the data path reaches is written once,
at decision time, as a 64-byte POD `DecisionRecord`: pid + psn, verdict
(`proxied` / `direct`), reason (`none`, `self`, `unknown-pid`, `not-proxied`,
the route reasons below, `late`, `watchdog`, `pool_exhausted`, `ipv6`,
`ipv6_blocked`, `ipv6_no_egress`),
source (`rule` / `tree` / `manual`), the rule's runtime policy id, proxy
group, `rule_engine_v3::config_version()` and a wall-clock timestamp.

- **Storage**: a fixed ring (16384 records, ~1.3 MB, never reallocated) plus
  one ticket per local port for TCP and for UDP (2 × 65536 atomics). Each
  record links to the previous ticket of its port, so a lookup walks back a
  short chain (≤ 8) when a port was reused towards another remote. A record
  is gone once the ring laps it; lookups stop at the first evicted link.
- **Writers**: the strand (TCP CONNECT after `PortTracker::publish` and the
  parked-SYN hand-off, including `late` rejections and IPv6; UDP BIND /
  CONNECT after the tracker write and parked-datagram release), the SYN
  injector (`watchdog`), a NETWORK worker (`pool_exhausted`) and the UDP park
  watchdog (`watchdog`). Multi-producer seqlock: ticket by `fetch_add`, slot
  claimed by CAS, payload stored as relaxed atomic words, sequence published
  with release. O(1), no lock, no allocation; a writer that loses its slot to
  a lapping writer drops the record (`decisions.dropped` in `/api/stats`).
- **Keys**: TCP by local port + remote IPv4 endpoint (the SOCKET event's
  `RemoteAddr[0]` / `RemotePort`, the same tuple the PortTracker keeps); UDP
  by local port (decisions are per port; per-packet destination excludes
  stay in the NETWORK workers). A record carrying a PID must match the row's
  PID, else it belongs to an earlier socket.
- **Readers**: `/api/tcp` and `/api/udp` take `proxy_status` /
  `route_reason` from the record and add `decision {verdict, reason,
  rule_id, source, group, config_version, at_ms, pid, psn[, late_verdict]}`
  with `decision_source: "recorded"`. Rows without a record (socket older
  than ProxyClaw, or evicted) are evaluated against the current rules as
  before and marked `decision: null`, `decision_source: "recomputed"`;
  listening sockets are `"none"`. Editing or deleting a rule therefore no
  longer changes what an established connection shows. `rule_id` is mapped
  back from the never-reused policy id, so it survives the rule's deletion.
- **Off the strand (v0.14 #3)**: `connection_service` reads the OS tables,
  the UdpSessionTable destination and the record (lock-free) on the HTTP
  thread, then makes one `exec_.query` that only copies per-row facts
  (`connection_facts`: pid alive, proxied, name, rule id for the record's
  policy id, and the fallback `route_reason` for unrecorded rows of proxied
  processes, evaluated against the strand-consistent tree / rules). The JSON
  is built after the query returns (`projection/connection_rows.cpp`, pure
  and unit tested), so the per-poll strand cost is a tree lookup per row
  plus the fallback for the few unrecorded proxied rows, and the CONNECT
  decisions queued behind it wait less.
- **One UI poll**: `GET /api/connections[?pid=X]` returns `{tcp, udp,
  active_pids, config_version}` (one table read per transport, one strand
  hop). The 2 s connection query feeds the network table and merges
  `active_pids` into the process tree's activity map; the tree has no poll of
  its own.
- **config_version** is a strand-owned counter in `rule_engine_v3`, bumped on
  every rule / exclude-CIDR reload (any config change except window geometry
  goes through `set_auto_rules`) and every manual hijack change; also in
  `/api/stats` and, read in the same strand hop as the rows, in
  `/api/connections`. A row whose `decision.config_version` is lower was
  decided under older rules; the UI marks it 规则已变更 (only where a rule /
  hijack was involved or the process is proxied now).
- **Hit rule and conflicts (v0.14 #4)**: the network table's 代理 · 规则 cell
  reads the record (`source` + `rule_id`, or the reason for `late` /
  `watchdog` / `pool_exhausted` / `ipv6` / `ipv6_blocked` / `ipv6_no_egress`),
  resolving rule ids to names via `/api/auto-rules`. Recomputed rows of a
  proxied process carry `estimate
  {source, rule_id}` from `rule_engine_v3::origin_of` under the current
  rules. Rows of a proxied process that more than one enabled rule claims
  carry `conflict {manual, winner, shadowed_rule_ids}` from
  `rule_engine_v3::conflict_of` (`rules/rule_conflict.hpp`): the enabled
  rules whose `matched_pids` hold the PID, in config order; the first wins
  unless the process is manually hijacked. It is computed in the existing
  strand snapshot (`fact_collector`), once per distinct proxied PID per
  poll and shared by its rows — one hash lookup per rule — and never on the
  CONNECT path. Conflicts describe the CURRENT rules; the recorded decision
  describes the rules at CONNECT.

### C++20 coroutine relay

- `acceptor.hpp`: Asio TCP acceptor spawns `relay_session` coroutine per connection
- `relay.hpp`: bidirectional async `pipe()` using `asio::co_spawn` + `async_read_some` / `async_write`; both halves share a `peer_closing` flag to suppress cascading teardown warnings (set only on non-EOF transport close, not half-close `shutdown_send`), and `classify_relay_pipe_error` demotes routine post-transfer peer resets (`transferred > 0`) from `WARN` to `DEBUG` while formatting OS error text via `error_code_message_utf8`
- `socks5_async.hpp`: SOCKS5 handshake as a coroutine (no blocking threads)

### Rule priority

1. **Manual rule** (PID exact match, sets `flags | MANUAL` on flat_tree entry) — highest
2. **Auto rule** (process name / cmdline match, config order) — sets `group_id`.
   The first matching rule decides the process (group, protocol, destination
   filter, decision-record rule); every enabled rule is still evaluated, so
   later matches stay in their `matched_pids` and are reported as shadowed
   (`conflict_of`). `mark_proxied` only lets a rule store its group when no
   earlier rule in config order holds the PID (v0.14 #4; before, a bulk
   apply let the last matching rule's group win).
3. **Default**: DIRECT (`group_id = 0`, no flags)

### Destination policy (v0.10.3)

One verdict, `rule_engine_v3::route_reason()` / `evaluate_destination()` in
`rules/traffic_filter.hpp`, is shared by the TCP SOCKET layer, the UDP SOCKET
layer (connected sockets), the UDP NETWORK layer (per packet, through the
published `PolicyTable`) and the connection list API. Order:

1. `rule.protocol` must cover the transport (auto rules only)
2. `default_exclude_cidrs` (global)
3. `dst_filter.exclude_cidrs`, then `dst_filter.exclude_ports`
4. `dst_filter.include_cidrs` (when non-empty, must match)
5. `dst_filter.include_ports` (when non-empty, must match)

CIDR lists may mix IPv4 and IPv6 ranges; a range only matches its own
family, so an include list without an IPv6 range never covers an IPv6
destination. IPv6 destinations take `evaluate_destination_v6` (same order,
local-scope IPv6 always counts as a global exclude).

Manual hijacks skip 1 and 3–5. Since v0.14 the connection list reads the
verdict recorded at decision time (see "Per-connection decision record") and
only falls back to evaluating it for rows without a record. `/api/tcp` and `/api/udp` return the verdict as
`proxy_status` plus `route_reason` (`none`, `global_exclude`, `rule_exclude`,
`rule_exclude_port`, `rule_include_cidr_miss`, `rule_include_port_miss`,
`rule_protocol`). Before v0.10.3 only the CIDR excludes reached the data path,
TCP ignored `protocol`, and the UI evaluated the full filter on its own.

### Auto rule matching

- **`process_name`**: glob match (`*` any sequence, `?` single char, case-insensitive). Examples: `python.exe`, `curl*`
- **`cmdline_pattern`**: two modes, auto-selected by pattern content:
  - **Keyword mode** (no `*` or `?`): space-separated fragments, ALL must appear as case-insensitive substrings, order-independent. `udp_client` matches `python.exe udp_client.py --port 8080`; `udp_client 8080` also matches; `udp_client 9090` does not.
  - **Glob mode** (contains `*` or `?`): full wildcard match against the entire cmdline, order-sensitive. `*udp_client*8080*` matches; `*8080*udp_client*` does not.
- **Lazy cmdline query**: `cmdline` is fetched via `NtQueryInformationProcess` only when a rule has `cmdline_pattern` set AND `process_name` already matched. Cached in `process_entry.cmdline_cache` (sentinel `\x01` = queried but failed/empty). Zero overhead when no rule uses cmdline.

### Process tree logic for auto rules (hack_tree pinned true since v0.9.0)

Find matching process → traverse to tree root (parent not matching same name) → set flags on root and all LC-RS descendants (including dynamically created children via ETW ProcessStart).

Since v0.9.0 the UI exposes only **Hack** and **Unhack** (no separate "Unhack Tree"); both operate in tree mode. The `AutoRule.hack_tree` field is preserved on disk for forward compatibility but `rule_engine_v3::set_auto_rules` pins it to `true` at load time, so a per-rule single-node mode does not exist at runtime. To spare a single descendant the user clicks Unhack on that specific node — clearing manual flags off a subtree leaves siblings unaffected.

The HTTP handler `process_handlers.cpp::handle_hijack` / `handle_unhijack` no longer reads the `tree` body/query parameter; the `process_tree_service` signature still takes `tree_mode` so a future per-rule exclude can plug in.

### PID recycling handling

- Windows recycles PIDs, and ETW delivers `ProcessStop` 1–2 s late (same as `ProcessStart`). Inside that window a new process can carry a PID whose dead owner is still in the tree. A tight spawn loop hits this routinely (measured: 1 in 30 fresh curls, 14 in 200 under a 1000-process storm).
- The tree's identity is `(pid, psn)` (`ProcessSequenceNumber`, boot-unique): `find_by_pid_psn` for ETW STOP and idempotent START; `add_entry` with a known PID and a different PSN tombstones the old entry first. The hot-path `find_by_pid` (SOCKET handlers) returns the latest owner, so `resolve_pid_now` verifies a known PID against the live PSN before trusting it.
- **Rule for any state keyed by a bare PID** (added after the second recycled-PID bug, 2026-09-07): it must say how it survives a recycled PID — either key it by `(pid, psn)` / PSN, or reset it on both owner-change hooks: `process_tree_manager::handle_stop` (ETW STOP) *and* the overwrite path in `handle_start_or_rundown` (a different-PSN insert over an existing PID; reached from ETW START and from the synchronous resolve). Rule match state (`AutoRule::matched_processes`, v0.15 #4) and per-process rule exclusions (`rule_engine_v3::exclusions_`, v0.13.1) are both keyed by `(pid, psn)`: both are runtime-only (never part of serialized `ConfigV2`), dropped for exact `(pid, psn)` by `rule_engine_v3::on_process_exit(pid, psn)` on both hooks (so a delayed STOP can never clobber a recycled owner), and validated against `(pid, psn)` / `(parent_pid, parent_psn)` on every lookup and tree-inheritance check (including manual hijack inheritance). Orphans (children whose parent is not in the tree yet) are parked by `(pid, psn)` in `domain::orphan_registry`, never by flat-tree index (`compact()` renumbers); they expire after 10 s (sweep every 30 s and after each lost-event rundown) and the registry is capped at 4096.
- PortTracker slots are not cleaned by ETW at all: `proxied` slots by relay teardown, `direct` / `abandoned` by SOCKET CLOSE, and the kernel-timestamp TTL covers what both miss (see "TCP SYN parking").
- Flat-tree LC-RS pointers are updated on tombstone; children are reparented to the nearest alive ancestor.

### Multi-proxy routing via proxy groups

- `ProxyGroup`: named proxy config with auto-increment `uint32_t id` (0 = default group), optional SOCKS5 RFC 1929 `user` / `password` credentials (v0.17; sanitized to `[REDACTED]` in diagnostic exports)
- `AutoRule.proxy_group_id` references a group
- Relay coroutine reads group config from a shared map (`proxy_group_table`) to determine SOCKS5 target and credentials

### UDP interception (mirrors TCP, per-port sessions)

- Same dual-layer architecture as TCP: `windivert_socket_udp` + `windivert_network_udp`. The NETWORK filter is `udp and outbound and !loopback` (an IPv6 datagram whose port is proxied, whose rule covers the destination port and whose destination is not local-scope follows `ipv6.mode`: `proxy` hands it to the relay as SOCKS5 UDP with ATYP 4, `block` drops it; otherwise it passes unchanged); a SOCKET CONNECT to a real IPv6 remote is counted (`ipv6_unmanaged`) and records an IPv6 decision, never a `PortTracker` port decision, while BIND stays a per-port decision because a dual-stack socket bound on the IPv6 layer can still send IPv4.
- First-packet parking (v0.11): `UdpPortTracker` slots are `empty` / `direct` / `proxied` / `dns_only` (v0.19: proxied process whose rule covers TCP only — port-53 DNS datagrams still route through `DnsResolver`, all other UDP passes direct) / `system_dns` (v0.19: `svchost (Dnscache)` UDP:53 intercepted transparently when System DNS Anti-Pollution is enabled). The SOCKET layer writes a decision for every BIND it sees (its own process included) and clears on CLOSE, then calls `windivert_network_udp::release(port)`. A NETWORK worker that meets an empty slot parks the datagram (`udp_first_packet_parker`, 1024 total / 64 per port, decision re-checked under the lock so none is stranded); release sends it per the decision; a watchdog sends anything older than `udp_first_packet.watchdog_ms` (default 20) direct and pins the port direct. Config `udp_first_packet.enabled=false` restores the old behavior. Slots are per address family (two arrays, IPv4 and IPv6): an event decides the family of its layer (an IPv6-layer CONNECT to an IPv4-mapped remote decides IPv4), a datagram follows its own family's slot and, while that is empty, the other family's (a dual-stack socket's BIND is on the IPv6 layer), and a CLOSE clears the other family's slot only when the same PID wrote it.
- Each app-level UDP port gets its own SOCKS5 UDP ASSOCIATE session (RFC 1928)
- **Per-packet addressing** (v0.10.3): the NETWORK worker does not reflect a proxied datagram. It hands `UdpOutbound{app_port, group_id, dst, payload}` to the relay (`UdpOutboundSink::submit`, a non-blocking post onto the relay strand) and consumes the original packet. Each datagram therefore keeps its own destination, so one socket that talks to several peers (DNS to two resolvers, STUN/WebRTC, games, QUIC) no longer has its packets sent to whichever destination was seen last. Before v0.10.3 the destination came from a per-port table entry that every packet overwrote.
- Upstream queues per app port; each port has one `flush_port` coroutine, so a slow SOCKS5 handshake for one socket only delays that socket. Limits (`UdpQueueLimits`): 8192 datagrams / 32 MB in flight overall, 512 per port, 1024 active ports; excess is dropped and counted (`[UDP-RELAY] Dropped datagram`, exposed in `/api/stats.limits`). If the session cannot be created, that port's queue is dropped instead of paying the handshake timeout per datagram.
- Downstream: the reply is injected with the source address the SOCKS5 UDP header names (the real responder), and only when that address:port is in the socket's peer set (peers it sent to; LRU, 1024 per socket). Other datagrams are dropped (`filtered`), like an address-and-port restricted NAT.
- `UdpSessionTable` (keyed by app port) holds app-side metadata for injection (app address, interface, pid, group) plus the most recent destination for the connection list and the DNS 10 s idle rule. Peer sets are dropped by the relay's 30 s cleanup once the route expires.
- Response routing stays per app port — no cross-process bleed
- `UdpTrackerEntry` is `{group_id, pid, policy_id}` — trivially copyable, `policy_id` indexes the published `PolicyTable`
- Dst excludes are evaluated per packet in the NETWORK worker via a `PolicyReader` (one generation compare per packet), for connected and unconnected sockets alike. WFP raises a SOCKET CONNECT event for each new remote an unconnected socket `sendto()`s, not only for `connect()`, so the SOCKET layer cannot tell a socket's only destination from one of many; before v0.10.3 it cleared the tracker slot on an excluded CONNECT, which also sent the socket's other destinations direct.
- The SOCKS5 UDP data socket binds the wildcard address (to reach a remote relay), so downstream drops any datagram whose sender is not the relay endpoint.
- See `src/udp/` for all UDP-specific files

### Adapter-free DNS architecture (v0.19)

v0.19 replaces the legacy `SetInterfaceDnsSettings` (`127.0.0.2`) adapter-mutating DNS forwarder with a unified, **zero-NIC-mutation** DNS stack shared across WinDivert and Hook modes:

- **Shared `DnsResolver` (`src/core/dns_wire.hpp`, `dns_cache.hpp`, `dns_policy.hpp`, `dns_resolver.hpp`)**:
  - Bounded LRU TTL cache (4096 entries, keyed by `(group_id, qname, qtype, qclass)`, clamping positive TTL to `[5s, 300s]` and negative SOA TTL to `[5s, 60s]`, stamping client TXIDs on hit).
  - Persistent per-group SOCKS5 UDP ASSOCIATE channel with bounded automatic RFC 7766 TCP-over-SOCKS5 fallback (60 s UDP cooldown when a proxy refuses UDP ASSOCIATE).
  - `DnsPolicy` built-in LAN bypass (single-label names, `.local`, `.lan`, `.home.arpa`, `.internal`, `.localdomain`, `in-addr.arpa`, `ip6.arpa`), user-configurable `dns.bypass_suffixes`, and exact-match proxy host anti-loop bypass (`set_bypass_hosts()`).
- **Per-process DNS anti-pollution (always on in both WinDivert & Hook modes)**:
  - For every proxied process (even TCP-only rules), outbound UDP:53 and TCP:53 (including LAN router DNS like `192.168.x.1:53`, excluding loopback/multicast) are intercepted ahead of `default_exclude_cidrs` (still honouring explicit per-rule `dst_filter`) and resolved through that process's proxy group against `dns.upstream_host:53`.
  - When `ipv6.mode == "block"` (and not `"proxy"`), proxied `AAAA` queries receive an instant empty NODATA reply for fast IPv4 fallback.
  - Upstream failure fails closed (`SERVFAIL`) to prevent DNS leaks; exiting ProxyClaw immediately restores direct DNS.
  - In Hook mode, `getaddrinfo` / `GetAddrInfoW` / `GetAddrInfoExW` are additionally intercepted in `proxyclaw_hook64.dll` / `proxyclaw_hook32.dll` and resolved to real IPs via `\\.\pipe\proxyclaw-hook-dns-v1` (bypass suffixes and host-offline fail-open stay on OS resolution).
- **Transparent system DNS anti-pollution (WinDivert opt-in, default OFF)**:
  - `DnsManager` (`src/core/dns_manager.hpp`) queries Windows `Dnscache` service PID via SCM (`QueryServiceStatusEx`) and arms WinDivert `system_dns` tracking without ever calling `SetInterfaceDnsSettings` or creating `dns_state.json`.
  - Legacy `dns.mode = "forwarder"` configs migrate smoothly to `"transparent"`; one-time startup `recover_crash_state()` still cleans up any pre-v0.19 `dns_state.json` backup.
  - `AAAA` is never stripped for system-wide `Dnscache` queries. Built-in LAN, user `dns.bypass_suffixes`, and configured proxy hostnames pass direct to local OS DNS.
  - **Automatic fail-open**: if the default proxy group becomes unreachable, `windivert_network_udp` re-injects the original packet directly to local OS DNS, arms a 5 s fast-bypass cooldown, sets `stats.dns.fallback = true` (pushed via `dns_status`), and auto-recovers on the first succeeding upstream probe after cooldown (or config change).

### Explicit resource caps & shared `(pid, psn)` metadata cache (v0.18)

- Every in-flight table and session pool enforces explicit upper bounds (`tcp_limiter_`, `UdpQueueLimits`, `ipv6_flow_table`, `hook_flow_table`, `DnsResolver` pending/TCP caps) and reports live usage, peaks, and overflow counters under `/api/stats.limits` and `/api/stats.dns_resolver`.
- `process_info_cache` (`src/process/process_info_cache.hpp`) caches static process metadata (image path, command line, Store Package Family Name) keyed by `(pid, psn)` with bounded LRU eviction and live PSN verification on lookup, avoiding repeated `OpenProcess` / PEB reads across rule matching, icon lookup, and `/api/processes/:pid/detail`.

### Logging, UTF-8 hygiene & signal-to-noise governance (v0.19.2)

- **UTF-8 pass-through & Windows codepage normalization (`core/utf8_utils.hpp`, `core/log.hpp`)**: `utf8_utils.hpp` (kept Quill-free so test fakes compile cleanly) implements pure RFC 3629 `is_valid_utf8`, `is_log_printable_byte`, `ensure_utf8` (CP_ACP / `GetOEMCP()` fallback with U+FFFD sanitization), and `error_code_message_utf8`. `make_quill_backend_options()` configures `quill::BackendOptions::check_printable_char = &is_log_printable_byte` so valid UTF-8 multi-byte bytes (Chinese install paths and process names) write directly to `proxyclaw.log` without `\xHH` escapes while control bytes (`< 0x20` except `\n`/`\t`, and `0x7F`) stay escaped.
- **API request logging & safe error serialization (`transport/route_registry.cpp`, `icon_handlers.cpp`)**: `/api/icon` explicitly sets `res.status = 200`, and `dispatch()` normalizes unset statuses to `200`. Fast (`< 50 ms`) `2xx` read-only polling `GET` routes (`/api/logs`, `/api/stats`, `/api/icon`, `/api/connections`, `/api/tcp`, `/api/udp`, `/api/processes`) log at `DEBUG`, while all mutations (`POST`/`PUT`/`DELETE`), slow requests (`>= 50 ms`), non-`2xx` responses, and non-polling `GET`s remain at `INFO`/`WARN`. `api_exception` payloads pass `ensure_utf8` and serialize with `nlohmann::json::error_handler_t::replace`.
- **Tree/rule noise reduction (`domain/process_tree_manager.cpp`, `rules/rule_engine_v3.hpp`)**: `[TreeMgr] Auto-matched` is demoted to `DEBUG` (eliminating 100% duplication with `[RULE]`), `Sync-resolved` emits `INFO` only when resolution takes `>= 5 ms` (`DEBUG` otherwise), and `Tree-inherited` matches fold per `(rule_id, lowercase_exe)` across a 60 s window (capped at 256 keys, reset on `set_auto_rules()`, printing `(+N similar in last 60s)` on the next window) so the 20,000-line / 2 MiB diagnostics ZIP (`GET /api/diagnostics/export`) spans far longer real-world intervals.

## API Endpoints

### Access control (v0.10.2)

The API listens on `127.0.0.1:18080` inside an elevated process, so loopback
binding alone is not a boundary: a page in the user's browser could otherwise
send requests to it. `src/transport/api_auth.hpp` (installed as the httplib
pre-routing handler in `middleware.cpp`) applies three checks to every request:

1. **Host** must be `127.0.0.1:18080` or `localhost:18080` (421 otherwise),
   which defeats DNS rebinding.
2. **Origin**, when present, must be the UI's own origin, or the origin of
   `PROXYCLAW_DEV_URL` in frontend dev mode (403 otherwise; honoured only
   with dev hooks, see below).
3. **Session token** on every `/api/` path: a per-launch random value from
   `BCryptGenRandom`, sent as the `proxyclaw_session` cookie (`HttpOnly;
   SameSite=Strict`) or the `X-ProxyClaw-Token` header (401 otherwise).

The host window navigates to `GET /api/session?t=<token>`, which sets the
cookie and redirects to `/`; the token never appears in static assets and is
redacted from the navigation log line. No CORS headers are sent and `OPTIONS`
is no longer answered. WebView2 web messages are accepted only from the origin
the host navigated to. Test harnesses set `PROXYCLAW_API_TOKEN` (32+ chars)
for the process they launch (with `--dev-hooks`) and send the header.

**Dev/test environment hooks (v0.13.1)** — HKCU environment variables can be
set by any unelevated process of the user, so a release build no longer
trusts them: `PROXYCLAW_DEV_URL`, `PROXYCLAW_API_TOKEN` and the WebView2
overrides (`WEBVIEW2_ADDITIONAL_BROWSER_ARGUMENTS`,
`WEBVIEW2_BROWSER_EXECUTABLE_FOLDER`, `WEBVIEW2_USER_DATA_FOLDER`,
`WEBVIEW2_RELEASE_CHANNEL*`, `WEBVIEW2_CHANNEL_SEARCH_KIND`,
`WEBVIEW2_*_SCRIPT_DEBUGGER`) are honoured only in debug builds or when the
elevated command line carries `--dev-hooks`; otherwise `main()` removes them
from the process environment (CRT and Win32 block) before the WebView2 loader
can read them, and logs each one it ignored (`common/dev_hooks.hpp`). The CI
harnesses (e2e, rule-policy, stress, WebView2 screenshots over CDP) pass
`--dev-hooks`.
Isolation from other local processes of the same user is out of scope; that
would need an ACL'd named pipe.

### Routes

```
GET    /api/session?t=<token>      - Set the session cookie, redirect to /
GET    /api/processes/:pid         - Single process info
GET    /api/processes/:pid/detail  - Process detail (cmdline, path); ?psn= -> 404 unless pid is still that process
GET    /api/hijack                 - List all hijacked PIDs
POST   /api/hijack/:pid            - Hijack a PID (manual rule); 400 if group_id does not exist
DELETE /api/hijack/:pid            - Unhijack a PID
POST   /api/hijack/batch           - Batch hijack / unhijack; 400 if group_id does not exist (hijack)
GET    /api/tcp                    - TCP connections (optionally ?pid=X)
GET    /api/udp                    - UDP connections (optionally ?pid=X)
GET    /api/connections            - {tcp, udp, active_pids, config_version} in one call (optionally ?pid=X; active_pids is never filtered); the UI's poll
GET    /api/auto-rules             - List auto rules
POST   /api/auto-rules             - Create auto rule
PUT    /api/auto-rules/:id         - Update auto rule
DELETE /api/auto-rules/:id         - Delete auto rule
POST   /api/auto-rules/:id/exclude/:pid - Exclude a running process from an auto rule (runtime only, keyed by pid+psn; 404 if rule or process missing)
DELETE /api/auto-rules/:id/exclude/:pid - Remove PID exclusion
GET    /api/proxy-groups           - List proxy groups
POST   /api/proxy-groups           - Create proxy group (400: port not 1-65535, empty host or host:port, type != socks5; optional RFC 1929 user/password supported since v0.17)
PUT    /api/proxy-groups/:id       - Update proxy group (same validation)
DELETE /api/proxy-groups/:id       - Delete proxy group
POST   /api/proxy-groups/:id/migrate - Migrate rules from one group to another before delete
POST   /api/proxy-groups/:id/test  - Measure latency to test_url
POST   /api/proxy-groups/:id/test-ipv6 - IPv6 egress check (marks/clears the group in ipv6_egress)
GET    /api/config                 - Get full config JSON
PUT    /api/config                 - Save full config JSON (proxy_groups validated as above)
GET    /api/stats                  - Counts (hijacked_pids, auto_rules_count, tree_ready, process_count, config_version, ipv6_unmanaged {tcp, udp}, ipv6_blocked {tcp, udp}, ipv6_proxied {tcp, udp}, ipv6 {...}, dns {state, mode, fallback, cache_hits, proxied, bypassed, fallback_count, ...}, dns_resolver {...}, interception {mode, active, hook {...}}, limits {...}, decisions {written, dropped, capacity}, tcp_syn_parking)
GET    /api/diagnostics/export     - One-click sanitized diagnostic ZIP (summary.json, config.sanitized.json with [REDACTED] passwords, proxyclaw.log, v0.18)
GET    /api/env                    - Environment info
POST   /api/shell/browse-exe       - Open file dialog for .exe
POST   /api/shell/reveal           - Reveal file in Explorer
```

The engine is always-on while `proxyclaw.exe` runs — there is no start/stop control plane. In WinDivert mode, the WinDivert layers + TCP acceptors + UDP relay + `DnsResolver` + `DnsManager` are initialized at startup and torn down on shutdown; in Hook mode (`interception.mode = "hook"`), the control & DNS named-pipe servers, loopback TCP/UDP relays, `DnsResolver`, and x64/x86 injector sweep run instead (no WinDivert handles or unused WinDivert acceptors are opened).

**Shutdown order (v0.13.1+).** `app::shutdown()` follows WinDivert's documented
`WinDivertShutdown` → join → `WinDivertClose` order instead of closing handles
under blocked workers: (1) flush the debounced window-geometry save, disarm
transparent system DNS (`dns_mgr_.stop()`), stop Hook mode (`hook_->stop()`) if
active; (2) phase 1 per WinDivert layer — NETWORK layers (`wd_network_`,
`wd_network_v6_`, `wd_network_udp_`) call `WinDivertShutdown(RECV)` and join
their workers (they drain the queue, re-injecting as usual, and exit on
`ERROR_NO_DATA`; the handle stays open for sends), SOCKET layers (`wd_socket_`,
`wd_socket_udp_`) call `WinDivertShutdown(BOTH)` and join their dedicated
receive threads (SOCKET handles are never associated with Asio's IOCP — see
PR #4); the SYN parker drains through the still-open NETWORK handle after the
TCP workers are gone; (3) TCP acceptors (in WinDivert mode) + `DnsResolver` +
HTTP API stop, `io_context` workers joined; (4) only then `WinDivertClose` on
all five handles (`wd_network_udp_`, `wd_socket_udp_`, `wd_socket_`,
`wd_network_`, `wd_network_v6_`), when no strand handler or UDP relay injection
can still use them. Unexpected `WinDivertRecv` errors back off 1 ms instead of
spinning.

**Runtime state written from more than one thread (v0.13.1).**
- Proxy groups for the TCP relay live in `proxy/proxy_group_table.hpp`: the
  config observer (API worker threads) builds a complete new map and publishes
  it with one pointer swap; relays take a `shared_ptr` snapshot per connection
  (no strand hop, no in-place `clear()` under readers). `app::sync_groups()`
  serialises rebuilds and always reads the latest config, so out-of-order
  observers cannot publish stale groups.
- Window geometry: the UI thread only schedules a save on `common/debouncer.hpp`
  (500 ms quiet period); the save runs on the debouncer thread through
  `config_store::mutate(…, config_change::ui_geometry)` — the same mutex as API
  mutations. Observers ignore that tag (no rule reload, no frontend push).
  `config_manager::save()` writes a unique temp file per save
  (`proxyclaw.json.<thread>.<seq>.tmp`) before the atomic rename.
- `http_api_server::start()` binds synchronously (`bind_to_port`) and waits
  until httplib's accept loop runs, instead of reporting success after a fixed
  100 ms sleep.
- Without a window, the console fallback waits for Ctrl+C / console close
  (`SetConsoleCtrlHandler`) instead of exiting after one hour; a GUI-subsystem
  build without a usable WebView2 shows a dialog with the browser URL and runs
  until it is dismissed.

Push events (delivered via `WM_PUSH_TO_FRONTEND` → `PostWebMessageAsJson`,
*not* over HTTP — see "Backend → frontend push" above):
- `process_update` — full process-tree snapshot, after the projection's
  100 ms coalesce window (and immediately once ETW rundown verification flips
  `tree_ready = true`)
- `auto_rule_changed` — `{action: string}`; tells the frontend to refetch
  rules-related state
- `dns_status` — current system DNS status payload on discrete state/fallback transitions

## Config Schema (`proxyclaw.json`)

```json
{
  "version": 2,
  "default_proxy": { "type": "socks5", "host": "127.0.0.1", "port": 7890 },
  "proxy_groups": [
    {
      "id": 0,
      "name": "default",
      "host": "127.0.0.1",
      "port": 7890,
      "type": "socks5",
      "user": "",
      "password": "",
      "test_url": "http://www.gstatic.com/generate_204"
    }
  ],
  "next_group_id": 1,
  "default_exclude_cidrs": ["127.0.0.0/8", "10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "169.254.0.0/16"],
  "auto_rules": [
    {
      "id": "...",
      "name": "...",
      "enabled": false,
      "process_name": "curl*",
      "cmdline_pattern": "",
      "image_path_pattern": "",
      "hack_tree": true,
      "protocol": "tcp",
      "proxy_group_id": 0,
      "dst_filter": {}
    }
  ],
  "ui": { "window_width": 1200, "window_height": 800, "dark_mode": true, "close_to_tray": true },
  "io_threads": 0,
  "log_level": "info",
  "dns": {
    "enabled": false,
    "mode": "transparent",
    "upstream_host": "8.8.8.8",
    "upstream_port": 53,
    "bypass_suffixes": []
  },
  "tcp_syn_parking": { "enabled": true, "watchdog_ms": 20, "pool_size": 256 },
  "udp_first_packet": { "enabled": true, "watchdog_ms": 20 },
  "ipv6": { "mode": "block" },
  "interception": { "mode": "windivert" }
}
```

- `default_exclude_cidrs` (and per-rule `dst_filter` CIDRs) accept both IPv4 and IPv6 CIDRs.
- `dns.mode` defaults to `"transparent"` (adapter-free WinDivert `Dnscache` interception, `enabled: false` by default); legacy `"forwarder"` configs migrate smoothly on load. `dns.bypass_suffixes` adds custom direct-DNS suffixes alongside built-in LAN suffixes.
- `tcp_syn_parking` and `udp_first_packet` are read at startup only (`enabled: false` is the kill switch; `watchdog_ms` is clamped to 5–50 and `pool_size` to 32–4096).
- `ipv6.mode` (`"block"` | `"proxy"` | `"direct"`, default `"block"`) is read at runtime.
- `interception.mode` (`"windivert"` | `"hook"`, default `"windivert"`) is read at startup only (restart to switch).

## Build

- **Dependencies**: header-only C++ libraries (`quill`, `nlohmann-json`, `cpp-httplib`, `asio`) are pinned in the root `vcpkg.json` manifest; WinDivert, Microsoft Detours, and WebView2 are restored and SHA256-verified by `python scripts/prepare_release_deps.py`; Python E2E/UI tooling dependencies are declared in `pyproject.toml` (`python -m pip install ".[dev]"`).
- **Configure**: `python scripts/prepare_release_deps.py`, then `cmake --preset windows` (VS 2022) or `cmake --preset windows-vs2026` (uses `CMakePresets.json` + `VCPKG_ROOT` manifest mode)
- **Build Release**: `cmake --build build --config Release`
- **Build Debug**: `cmake --build build --config Debug`
- **32-bit Hook DLL (WOW64)**: `cmake -S . -B build-hook32 -G "Visual Studio 18 2026" -A Win32 -DPROXYCLAW_HOOK32_ONLY=ON -DPROXYCLAW_DETOURS_DIR=... && cmake --build build-hook32 --config Release`
- **Unit tests**: `ctest --test-dir build -C Release --output-on-failure --parallel 4` (28+ native CTest targets covering auth, DNS wire/policy/cache/manager, config, logging/UTF-8 decoding, diagnostics, projection, rules & burst suppression, concurrency, TCP/UDP redirect & duplex relay error classification, IPv6, hook protocol/pipes/busy-retry/ACL preflight, resource caps, latency histogram, process info cache & off-strand chain prefetch, and runtime state — see `CMakeLists.txt`; system libs include `ole32`, `oleaut32`, `taskschd`, and `advapi32`)
- **Run** (admin required): `.\build\Release\proxyclaw.exe`
- **Frontend dev**: `cd frontend && npm run dev`, then start proxyclaw.exe with `PROXYCLAW_DEV_URL=http://localhost:5173` and `--dev-hooks` (release builds ignore the variable otherwise; the window enters through `/api/session`, proxied by Vite)
- **Frontend lint, typecheck, tests & build**: `cd frontend && npm run lint && npm run typecheck && npm test && npm run build` — works standalone without writing into `frontend/src/`; CMake generates `build/generated/frontend/version.ts` out-of-tree and Vite aliases `@/version` there when present (falling back to tracked `src/version.fallback.ts`).
- **Refresh-coalesce toggle** (default ON since v0.10): pass `-DPROXYCLAW_PROJECTION_COALESCE=OFF` to disable the 100 ms coalesce timer when benchmarking (see "Coalescing" in Key Architectural Decisions).

### Resource path resolution (v0.9.0 / UTF-8 v0.18.1)

Earlier versions resolved `proxyclaw.log`, `proxyclaw.json`, `dns_state.json`, and `frontend/dist` against the launching shell's cwd, which silently broke when running under Task Scheduler (cwd = `system32`), via shortcut, or from a parent directory. Resource paths are anchored explicitly to `exe_directory()` (`src/core/exe_paths.hpp`) using wide `std::filesystem::path` and UTF-8 encoding (`assets/proxyclaw.manifest` enables `activeCodePage=UTF-8`, verified end-to-end under non-ASCII/Chinese install paths since v0.18.1):

- **`src/core/exe_paths.hpp`** — exposes `exe_path()` / `exe_directory()` / `exe_relative(name)` and UTF-8 helpers.
- **`proxyclaw.log`** — written to `exe_directory() / "proxyclaw.log"` (set in `main.cpp::setup_logger`).
- **`proxyclaw.json`** — `--config <path>` (parsed via `GetCommandLineW` / `CommandLineToArgvW`) if explicitly passed, otherwise `exe_directory() / "proxyclaw.json"`.
- **`dns_state.json`** — legacy pre-v0.19 crash-recovery path (`exe_relative("dns_state.json")`), restored once on startup if present and never newly created in v0.19+.
- **`frontend/dist`** — `http_api_server::setup_static_files` anchors to `get_executable_dir()` (release zip layout: `<exe>/frontend/dist`; dev build layout: `<exe>/../../frontend/dist`) and mounts static assets cleanly across arbitrary Unicode paths.

One deliberate exception (v0.9.6): the **WebView2 user data folder** — pure browser cache, not configuration — lives in `%LOCALAPPDATA%\ProxyClaw\webview_data` (`exe_paths.hpp::local_app_data_directory`, falling back to exe-relative `proxyclaw_webview_data` only if `%LOCALAPPDATA%` cannot be resolved). It cannot be exe-relative: when the app is installed under `Program Files`, WebView2's sandboxed child processes cannot use a user data folder inside the install directory and controller creation fails with `0x800700aa` (issue #5).

The autostart Task Scheduler entry pins `--config <abs path>` explicitly so a system32-cwd launch still finds the user's config. `--minimized` is also part of the registered command line when "Start minimized to tray" is on.

## Build notes

- WinDivert and ETW process monitoring require administrator privileges. The UAC + PerMonitorV2 + UTF-8 `activeCodePage` manifest (`assets/proxyclaw.manifest`) is embedded via `assets/proxyclaw.rc` with `/MANIFEST:NO`.
- ~35 translation units after the four-layer refactor. `CMakeLists.txt` enables `/MP` for parallel compilation and `PROXYCLAW_ENABLE_PCH` precompiled headers on `proxyclaw` (disabled in `windows-clangd` preset); first clean build is noticeably longer than incremental builds.
- Frontend builds to static files served by cpp-httplib at runtime; dev mode uses Vite's proxy to port 18080.
- Kill `proxyclaw.exe` before rebuilding (MSVC LNK1104 error otherwise).
- `python scripts/verify.py` runs the frontend lint, typecheck, unit tests and build, the native build (`--parallel 4`), `ctest --parallel 4`, the layering checks (`scripts/check_layering.py`, also run in CI), packaging script unit tests (`tests/test_packaging_scripts.py`), unprivileged loopback harnesses (`tests/run_proxy_health_tests.py`, `tests/run_dns_network_tests.py`), and the elevated e2e suites (`tests/e2e_rule_policy.py`, `tests/e2e_hook_mode.py`, `tests/e2e_api_test.py`), each stage with its own timeout. The e2e stage needs an administrator shell; `--no-e2e` skips only the elevated e2e suites (loopback harnesses still run). `--stress` adds the bounded stress smoke (`tests/stress_backend.py --ci`).

### E2E testing in CI

`.github/workflows/release.yml` runs on every push and PR to `main` (split into `build` → `e2e` → `publish` jobs so fast unit/lint/build feedback arrives independently and release publishing is not blocked by transient e2e flakes):

- **Build & unit job**:
  - `scripts/check_layering.py`, `tests/test_packaging_scripts.py`, `.cache/` SDK download + `VCPKG_DEFAULT_BINARY_CACHE` caching via `actions/cache`, frontend `npm run lint` / `npm run typecheck` / `npm test` / `npm run build` (using out-of-tree `build/generated/frontend/version.ts`), native x64 Release build (`proxyclaw.exe` + `proxyclaw_hook64.dll`), 32-bit WOW64 build (`proxyclaw_hook32.dll` + `hook32_probe.exe`), and `ctest --parallel 4` (all native unit tests);
  - `tests/run_proxy_health_tests.py` and `tests/run_dns_network_tests.py` — the loopback harnesses (SOCKS5 relay, UDP cleanup, DNS forwarder);
- **E2E job** (consumes the packaged portable zip, Python test deps installed via `pyproject.toml`):
  - `tests/e2e_rule_policy.py` — launches the built `proxyclaw.exe` with the real WinDivert driver and judges rules, SOCKS5 auth, UDP per-packet addressing, per-process UDP/TCP:53 DNS rewriting & bypass, IPv6 block/proxy, and the staged speed test by what actually leaves the machine;
  - `tests/e2e_hook_mode.py` — launches the built `proxyclaw.exe` in Hook mode (`interception.mode = "hook"`), verifies x64 + 32-bit WOW64 Detours injection, TCP/UDP redirect via SOCKS5, IPv6 handling, `getaddrinfo` / `GetAddrInfoExW` real-IP resolution via `\\.\pipe\proxyclaw-hook-dns-v1`, bypass suffixes, fail-closed on dead proxy, and `/api/tcp` original-destination display;
  - `tests/ui_webview2_screenshots.py` — opens the packaged app in a real WebView2 window over CDP, fails on any console / page error, and uploads the `ui-screenshots` artifact used by the README;
  - `tests/shutdown_stress.py` — 24-round close-while-proxying stress test guarding against shutdown hangs, handle races, and exit crashes;
  - `tests/e2e_api_test.py --exe <packaged proxyclaw.exe>` — the management API suite against the packaged app (including Unicode install-path smoke test, sanitized diagnostic ZIP export, and adapter-free transparent system DNS round-trip / cache / bypass / fail-open verification);
  - `tests/stress_backend.py --ci --duration 45` — bounded performance baseline smoke on the packaged app (paired with `tests/compare_stress.py` for before/after regression comparisons); JSON summary uploaded as `stress-summary`.

The Playwright push tests and HTTP log-scan helpers that predate the React frontend remain local-only history; the longer stress scenarios (`--scenario steady`, `--visibility-cycle`) are local tools.

