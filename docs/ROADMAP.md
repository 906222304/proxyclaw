# ProxyClaw 路线图

> **English summary.** v0.14–v0.19 are complete (**v0.19.1**, 2026-12-02): explainable per-connection decisions, split CI with `/W4` & ESLint, `(pid, psn)` rule matching, child-process-tree exceptions, engine status view with versioned config import/export, editable app presets with Store package identity matching, IPv6 TCP/UDP proxy, driverless Hook mode with TCP/UDP proxy, 64/32-bit (WOW64) injection (`proxyclaw_hook64.dll` + `proxyclaw_hook32.dll`), skip/failure observability, SOCKS5 username/password authentication (RFC 1929), performance baseline & comparison tooling (`stress_backend.py` + `compare_stress.py`), explicit resource caps across TCP/UDP/IPv6/Hook/DNS (`/api/stats.limits`), a shared `(pid, psn)` process info cache with live PSN verification, one-click sanitized diagnostic ZIP export (`GET /api/diagnostics/export`), full UTF-8/Unicode install-path support, an adapter-free DNS stack across both WinDivert and Hook modes (always-on per-process UDP/TCP:53 rewriting with a shared TTL-cached SOCKS5 resolver, Hook-mode real-IP `getaddrinfo`/`GetAddrInfoW`/`GetAddrInfoExW` resolution over a dedicated named pipe, and opt-in WinDivert transparent `Dnscache` interception with built-in LAN + user `dns.bypass_suffixes` direct bypass and automatic proxy-down fail-open), and engineering/doc maintenance (out-of-tree `version.ts`, `pyproject.toml`, `vcpkg.json` manifest, WebView2 screenshot readiness stabilization, and synced architecture/troubleshooting docs). Not planned: installer or Windows Service split (stay portable zip), custom WFP driver (Draft PR #15 closed; WinDivert default + Hook driverless is the two-track model), default DLL injection, Fake-IP (`198.18.0.0/15` + `ATYP=3`) synthetic pools (real-IP resolution chosen for app/UDP/CIDR compatibility), WinDivert `RecvEx`/`SendEx` batching (skipped after v0.18 baseline), full TUN backend, built-in multi-protocol nodes, HTTP upstream (rejected with 400), hot-switching interception mode without restart, and a dedicated self-hosted nightly soak runner.

当前版本 **v0.19.1**（2026-12-02），v0.14–v0.19 路线图已全部完成（v0.19.1 修复设置页长状态提示挤压标题与推出开关、补齐按进程 DNS 前端状态/统计展示并清理 Hook 短命进程误报；v0.19 交付不改网卡的新一代 DNS 体系：公共 TTL 解析引擎与 WinDivert/Hook 双模式按进程 53 端口重写、Hook 模式按进程真实 IP `getaddrinfo` 解析、WinDivert 免改网卡透明系统 DNS 防污染与直连后缀/断线自动回落，并一次性收口构建目录生成 `version.ts`、`pyproject.toml`、`vcpkg.json` manifest、WebView2 截图稳定化以及架构/排障文档同步）。本文只列尚未完成的工作；已完成项见 [CHANGELOG](../CHANGELOG.md)。

**原则**：先有唯一的事实来源（CONNECT 时记录的决定），界面、统计和 IPv6 标注都从它读取；性能改动必须先有能测出判定延迟与漏代理的基准；保持绿色便携包形态，把精力集中在核心代理能力；不修改 Windows 网卡 DNS，避免崩溃残留或代理断线拖垮整机网络。

## 下一阶段规划

v0.19 收口后，先通过真机日常使用（含 WinDivert / Hook 双模式 DNS 防污染与一键诊断包）收集真实场景反馈，再决定下一里程碑重点。

## 暂不计划

以下方向经确认暂不立项，避免分散维护精力：

- **安装包与服务化拆分**：保持绿色便携压缩包形态，不做 Program Files 安装包，也不拆分为「普通权限 UI + Windows 后台服务」。
- **自研 WFP 驱动**：需要微软签名与 EV 证书；已采用「WinDivert（默认）+ v0.17 Hook 模式（官方无驱动替代）」双路线，设计草案 PR #15 已关闭。
- **Fake-IP（`198.18.0.0/15`）+ `ATYP=3` 虚拟地址池**：跨进程传递 IP、应用缓存、UDP/QUIC 及基于 IP/CIDR 的规则排除兼容坑较多；v0.19 采用真实 IP 代理查询 + TTL 缓存路线，优先稳定与一致性。
- **WinDivert `RecvEx` / `SendEx` 批处理**：v0.18 实测基线表明内核到 `WinDivertRecv` 开销仅 ~120 µs（占比 <2%），无缓冲池耗尽，当前无需引入批处理复杂度。
- **其他非核心能力**：默认 DLL 注入、完整 TUN 后端、内置多协议代理节点、HTTP 代理上游（继续在保存时返回 400 拒绝）、运行时免重启热切换拦截模式、自托管 runner 夜间浸泡测试。自动切换上游只影响新连接，已建立的 TLS / SSE / WebSocket 不能透明迁移。
