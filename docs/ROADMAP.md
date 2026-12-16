# ProxyClaw 路线图

> **English summary.** v0.14–v0.19 are complete (**v0.19.1**, 2026-12-02): explainable per-connection decisions, split CI with `/W4` & ESLint, `(pid, psn)` rule matching, child-process-tree exceptions, engine status view with versioned config import/export, editable app presets with Store package identity matching, IPv6 TCP/UDP proxy, driverless Hook mode with TCP/UDP proxy, 64/32-bit (WOW64) injection (`proxyclaw_hook64.dll` + `proxyclaw_hook32.dll`), skip/failure observability, SOCKS5 username/password authentication (RFC 1929), performance baseline & comparison tooling (`stress_backend.py` + `compare_stress.py`), explicit resource caps across TCP/UDP/IPv6/Hook/DNS (`/api/stats.limits`), a shared `(pid, psn)` process info cache with live PSN verification, one-click sanitized diagnostic ZIP export (`GET /api/diagnostics/export`), full UTF-8/Unicode install-path support, an adapter-free DNS stack across both WinDivert and Hook modes (always-on per-process UDP/TCP:53 rewriting with a shared TTL-cached SOCKS5 resolver, Hook-mode real-IP `getaddrinfo`/`GetAddrInfoW`/`GetAddrInfoExW` resolution over a dedicated named pipe, and opt-in WinDivert transparent `Dnscache` interception with built-in LAN + user `dns.bypass_suffixes` direct bypass and automatic proxy-down fail-open), and engineering/doc maintenance (out-of-tree `version.ts`, `pyproject.toml`, `vcpkg.json` manifest, WebView2 screenshot readiness stabilization, and synced architecture/troubleshooting docs). Next (**v0.19.2**, planned from an 85-hour, 28.29 MB real-world `proxyclaw.log` audit covering 263,440 lines, 25,675 TCP relays, and 1,488 UDP/DNS sessions with 0 crashes): four-phase quality, observability, and Hook concurrency hardening — (1) UTF-8 log pass-through (`BackendOptions::check_printable_char`), a sub-millisecond Task Scheduler COM fast path for `autostart_service` with UTF-8-decoded `schtasks` fallback, `replace` JSON error handling in `route_registry`, and explicit `200` status on `/api/icon`; (2) log signal-to-noise governance (demoting fast `<50 ms` `2xx` polling GETs, duplicate `[TreeMgr] Auto-matched`, and sub-5 ms `Sync-resolved` to `DEBUG`, plus 60 s `(rule_id, exe)` burst suppression for `Tree-inherited` to extend 20,000-line diagnostic bundle history); (3) Hook injection & concurrency hardening (skipping `System32\conhost.exe`, adding `IsTokenRestricted` + DLL-path `AccessCheck` preflight for restricted sandboxes such as Codex Windows Sandbox, enriching `[HOOK]` logs with process names/`win32_error` and skip deduplication, scaling `proxyclaw-hook-v1` to 16 pipe instances with `ERROR_PIPE_BUSY` retry, and prefetching live PID chains/PSNs off `strand_`); and (4) TCP duplex `pipe()` teardown cleanup via a shared `peer_closing` flag and demoting post-transfer peer resets to `DEBUG`. Not planned: installer or Windows Service split (stay portable zip), custom WFP driver (Draft PR #15 closed; WinDivert default + Hook driverless is the two-track model), default DLL injection, Fake-IP (`198.18.0.0/15` + `ATYP=3`) synthetic pools (real-IP resolution chosen for app/UDP/CIDR compatibility), WinDivert `RecvEx`/`SendEx` batching (skipped after v0.18 baseline), full TUN backend, built-in multi-protocol nodes, HTTP upstream (rejected with 400), hot-switching interception mode without restart, and a dedicated self-hosted nightly soak runner.

当前版本 **v0.19.1**（2026-12-02），v0.14–v0.19 路线图已全部完成（v0.19.1 修复设置页长状态提示挤压标题与推出开关、补齐按进程 DNS 前端状态/统计展示并清理 Hook 短命进程误报；v0.19 交付不改网卡的新一代 DNS 体系：公共 TTL 解析引擎与 WinDivert/Hook 双模式按进程 53 端口重写、Hook 模式按进程真实 IP `getaddrinfo` 解析、WinDivert 免改网卡透明系统 DNS 防污染与直连后缀/断线自动回落，并一次性收口构建目录生成 `version.ts`、`pyproject.toml`、`vcpkg.json` manifest、WebView2 截图稳定化以及架构/排障文档同步）。本文只列尚未完成的工作；已完成项见 [CHANGELOG](../CHANGELOG.md)。

**原则**：先有唯一的事实来源（CONNECT 时记录的决定），界面、统计和 IPv6 标注都从它读取；性能改动必须先有能测出判定延迟与漏代理的基准；保持绿色便携包形态，把精力集中在核心代理能力；不修改 Windows 网卡 DNS，避免崩溃残留或代理断线拖垮整机网络。

## 下一阶段规划

### v0.19.2（基于 85 小时真机日志的质量、可观测性与 Hook 并发加固）

基于 v0.19.0 连续运行 85 小时、28.29 MB 真实 `proxyclaw.log` 的全量审计（263,440 行日志、25,675 次 TCP 中继、1,488 个 UDP/DNS 会话，全程 0 崩溃/0 致命错误），识别出日志编码与信噪比、自启查询开销、沙盒/高并发 Hook 注入及 TCP 双工收尾伪警告等四类工程短板，按以下四阶段依次收口：

- **阶段 1（编码一致性与自启/API 修复）**：
  - Quill `BackendOptions::check_printable_char`（`core/log.hpp` / `core/utf8_utils.hpp`）放行 UTF-8 多字节字符（仅转义控制字符），消除中文路径与进程名 `\xHH` 乱码；
  - `autostart_service` 改用 Task Scheduler COM 接口快速查询与删除任务（`<1 ms`、零子进程，消除中文 Windows `schtasks` GBK 编码错配与日志重复前缀，同时保留 UTF-8 解码后的 `schtasks` 回退用于建任务与兜底）；
  - `route_registry` 异常 JSON 序列化统一先转安全 UTF-8 并启用 `nlohmann::json::error_handler_t::replace` 容错，避免非 UTF-8 异常消息导致序列化崩溃；
  - `/api/icon` 显式设置 `res.status = 200`（不附带 `Cache-Control`）。
- **阶段 2（日志信噪比治理）**：
  - 高频只读轮询 `GET` 接口（耗时 `<50 ms` 且返回 `2xx` 的 `/api/logs`、`/api/stats`、`/api/icon`、`/api/connections`、`/api/tcp`、`/api/udp`、`/api/processes` 等）降级为 `DEBUG`，完整保留所有变更写操作（`POST`/`PUT`/`DELETE`）与慢请求（`>=50 ms`）/异常请求的 `INFO`/`WARN`；
  - 移除 `process_tree_manager` 中与 `[RULE]` 完全重复的 `[TreeMgr] Auto-matched` `INFO` 刷屏（降为 `DEBUG`）；
  - 常规 `Sync-resolved` 降为 `DEBUG`（仅耗时 `>=5 ms` 的慢解析输出 `INFO`）；
  - `Tree-inherited` 按 `(rule_id, exe)` 在 60 秒窗口内聚合折叠（首条与跨窗续发输出 `INFO` 并附带 `(+N similar in last 60s)` 抑制计数，其余降为 `DEBUG`），大幅延长 20,000 行诊断包的有效回溯时长。
- **阶段 3（Hook 注入精准度、沙盒兼容与高并发加固）**：
  - 跳过受信任的系统控制台宿主 `System32\conhost.exe`（及 `SysWOW64\conhost.exe`）注入，标记为内部 `system_host` 且不计入 `skip_reasons` 统计或错误徽标；
  - `process_is_restricted` 补齐 `IsTokenRestricted` 检测，并增加目标进程令牌对 DLL 路径的 `AccessCheck` 读取/执行权限预检（解决 Codex Windows Sandbox 等受限令牌在桌面私人目录因 ACL 拒读导致远端加载 DLL 失败的问题，在注入前精准归类为 `restricted`）；
  - `[HOOK]` 注入与失败日志补充进程名与 `win32_error`，并对同类跳过进程（`wow64`/`restricted`/`signed_only`）按 `(exe, result)` 去重降噪；
  - 控制管道 `\\.\pipe\proxyclaw-hook-v1` 扩容至 16 实例（`kControlPipeThreads = 16`），并在 DLL 端（`hook_pipe_client.hpp`）增加截止时间内对 `ERROR_PIPE_BUSY` 的 `WaitNamedPipeW` 循环重试；
  - 将进程树未知祖先链（`prefetch_live_chain`）与单进程 PSN Win32 查询预取移出全局 `strand_`，在管道工作线程预取后传给 `resolve_pid_now`。
- **阶段 4（TCP 中继双工收尾降噪）**：
  - 在 `relay.hpp` 双向 `pipe()` 协程间共享 `peer_closing` 标志抑制连带闭合伪警告（半关闭 EOF 不置位），并通过 `classify_relay_pipe_error` 将已传输数据（`transferred > 0`）后的常规对端 `RST` 从 `WARN` 降为 `DEBUG`，同时对系统错误描述做 UTF-8 安全转码。

## 暂不计划

以下方向经确认暂不立项，避免分散维护精力：

- **安装包与服务化拆分**：保持绿色便携压缩包形态，不做 Program Files 安装包，也不拆分为「普通权限 UI + Windows 后台服务」。
- **自研 WFP 驱动**：需要微软签名与 EV 证书；已采用「WinDivert（默认）+ v0.17 Hook 模式（官方无驱动替代）」双路线，设计草案 PR #15 已关闭。
- **Fake-IP（`198.18.0.0/15`）+ `ATYP=3` 虚拟地址池**：跨进程传递 IP、应用缓存、UDP/QUIC 及基于 IP/CIDR 的规则排除兼容坑较多；v0.19 采用真实 IP 代理查询 + TTL 缓存路线，优先稳定与一致性。
- **WinDivert `RecvEx` / `SendEx` 批处理**：v0.18 实测基线表明内核到 `WinDivertRecv` 开销仅 ~120 µs（占比 <2%），无缓冲池耗尽，当前无需引入批处理复杂度。
- **其他非核心能力**：默认 DLL 注入、完整 TUN 后端、内置多协议代理节点、HTTP 代理上游（继续在保存时返回 400 拒绝）、运行时免重启热切换拦截模式、自托管 runner 夜间浸泡测试。自动切换上游只影响新连接，已建立的 TLS / SSE / WebSocket 不能透明迁移。
