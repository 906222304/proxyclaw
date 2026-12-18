# 交接文档

更新于 2026-12-16。记录项目当前状态、进行中的工作和接手要点。

## 项目概况

- ProxyClaw：Windows 进程级 SOCKS5 代理。后端 C++23，前端 React 19 + WebView2。
- 默认分支 `main`，最新发布 **v0.19.2**（2026-12-16）。
- 近期已发布版本：
  - **v0.15.0**（2026-11-22）：可选 Hook 注入拦截模式（#16）、DNS 仅 TCP 启动（#10）与后台异步启用（#11）、全路径图标缓存与退避（#12）、进程树 `psn`（#13）。
  - **v0.15.1**（2026-11-23）：修复连接列表重复行 key 重影，移除规则编辑器禁用开关（#17）。
  - **v0.15.2**（2026-11-24）：修复 Hook 模式 `/api/tcp` 展示、移除控制管道无超时 `FlushFileBuffers`、绑定非回环网卡 IP 直连放行、子进程/巡检代次竞态与 `child_failed` 回退、Hook 与 WinDivert 解耦（#18）。
  - **v0.16.0**（2026-11-25）：CI 拆分与 `/W4` + ESLint（#19）、文档与旧注释清理（#20）、规则匹配状态按 `(pid, psn)` 键控与进程树快捷建规（#21）、子进程树例外（#22）、引擎状态面板与配置导入/导出（#23）、可编辑应用预设与 Store 包身份匹配及网络活动一键建规（#24），v0.14 与 v0.15 路线图全部收口。
  - **v0.17.0**（2026-11-26）：SOCKS5 RFC 1929 用户名/密码认证（#26）、Hook 注入与跳过原因可观测性（#27）、32 位 WOW64 进程注入与跨架构子进程注入及双架构打包（#28）、Hook 模式 UDP 代理（#29），v0.17 路线图全部收口。
  - **v0.18.0**（2026-11-26）：性能基准与对比工具（#30）、TCP/UDP/IPv6/Hook/DNS 全链路显式资源上限与 `/api/stats.limits`（#31）、共享 `(pid, psn)` 进程信息缓存与单句柄 PSN 校验（#32）、一键脱敏诊断包 ZIP 导出（#33），v0.18 路线图全部收口（`RecvEx`/`SendEx` 批处理经基线验证跳过）。
  - **v0.18.1**（2026-11-27）：修复中文/非 ASCII 安装路径下前端静态文件挂载 404 问题，统一宽字符路径解析、`cpp-httplib` UTF-8 挂载、宽字符 CLI 参数解析与 manifest UTF-8 代码页（#35）。
  - **v0.19.0**（2026-12-01）：不改网卡的新一代 DNS 体系（公共 TTL 缓存 SOCKS5 解析引擎与 WinDivert/Hook 双模式按进程 UDP/TCP:53 重写 #36、Hook 模式按进程真实 IP `getaddrinfo`/`GetAddrInfoW`/`GetAddrInfoExW` 解析 #37、WinDivert 免改网卡透明 `Dnscache` 系统 DNS 防污染与直连后缀/断线自动回落及 UI/诊断集成 #38）、工程维护收尾（构建目录生成 `version.ts`、`pyproject.toml`、`vcpkg.json` manifest #39）与 WebView2 截图稳定性及 v0.17–v0.19 文档同步（#40），v0.19 路线图全部收口。
  - **v0.19.1**（2026-12-02）：修复设置页长状态提示挤压标题与推出开关、Hook 模式下关闭态禁用透明系统 DNS 开关、引擎状态与网络页补齐按进程 DNS 实时状态/计数展示，以及清理 Hook 巡检短命退出进程的 `open_failed` 误报（#41）。
  - **v0.19.2**（2026-12-16）：修复 Unicode `DefWindowProcW` 窗口标题截断（#42），并基于 85 小时真机日志完成四阶段质量、可观测性与 Hook 并发加固：Quill UTF-8 日志透传、Task Scheduler COM 自启快速路径与中文编码规范化、`/api/icon` 200 状态码与异常安全序列化、轮询/进程树/中继日志降噪（含 `Tree-inherited` 60 秒突发折叠）、跳过 `System32\conhost.exe`、`IsTokenRestricted` + DLL `AccessCheck` 沙盒预检、控制管道 16 实例扩容 + `ERROR_PIPE_BUSY` 循环重试、线程外进程链预取以及 TCP 双工 `peer_closing` 收尾降噪（#43）。
- 贡献者只能是 906222304，提交邮箱 `58179067+906222304@users.noreply.github.com`。
- 流程：功能在分支上做 → 开 draft PR → CI 全绿 → **用户明确同意后**才合并、打 tag、发布。

## 进行中的 PR

当前无阻塞中的功能 Draft PR。

已关闭放弃：
- PR #14（`feat/tree-a11y`，进程树键盘 / ARIA 收益不大，已从路线图移除）。
- PR #15（`docs/wfp-driver-design`，已确定采用「WinDivert 默认 + Hook 无驱动替代」双路线，自研 WFP 驱动留在暂不计划）。

## Hook 模式（v0.15.0 起，v0.17.0 补齐 UDP / 32 位 / 可观测性，v0.19.0 补齐按进程 DNS，v0.19.2 并发与沙盒预检加固）

### 配置

- `interception.mode`：`windivert`（默认）或 `hook`，**重启后生效**。
- `/api/stats.interception` 返回当前实际在跑的模式、`active` 状态与 hook 计数（含 `wow64_enabled`、`live_injected`、`skip_reasons`、`udp_*` 与 `dns_*` 计数；`skip_reasons` 保持精确 5 键 `wow64` / `restricted` / `signed_only` / `open_failed` / `failed`）。前端「设置 → 网络 → 拦截方式」与「引擎状态」卡片会显示这些值。

### 结构

- `src/hook/hook_protocol.hpp` + `src/hook/hook_pipe_client.hpp`：控制命名管道 `\\.\pipe\proxyclaw-hook-v1`（请求 40 字节、应答 16 字节，含 `connect` / `child` / `child_failed` / `udp_send` / `udp_close`）与专用 DNS 命名管道 `\\.\pipe\proxyclaw-hook-dns-v1`（x86/x64 ABI 一致的 `dns_request` / `dns_reply`，用于 `resolve_host`）；DLL 端通过 `call_pipe_with_retry` 在截止时间内（控制 `1000 ms` / DNS `6000 ms`）对 `ERROR_PIPE_BUSY` 执行 `WaitNamedPipeW` 循环重试。
- `src/hook/hook_pipe_server.hpp`：模板化重叠管道服务端，控制管道 `proxyclaw-hook-v1` 扩容至 **16 实例**（`kControlPipeThreads = 16`），DNS 管道 16 线程；用 `GetNamedPipeClientProcessId` 确认调用方 PID，写回响应后使用带超时、可被 `stop_event_` 取消的重叠读等待客户端关闭（不调用同步 `FlushFileBuffers`）。
- `src/hook/hook_mode.{hpp,cpp}` + `src/hook/hook_inject_tracker.hpp` + `src/hook/hook_status.hpp`：
  - 管道工作线程在 `asio::post(strand_, ...)` 前先在 strand 外预取目标进程 live PSN 与未知祖先链（`process_tree_manager::prefetch_live_chain`），再传给 `resolve_pid_now(pid, &prefetched)` 在 strand 上复用规则、进程树、网段和端口过滤、IPv6 模式与共享 `DnsResolver` 判定（避免在 `strand_` 上阻塞调用 `OpenProcess`）。
  - 每秒巡检一次，按巡检代次（generation）跟踪已注入与被跳过的 `(pid, psn)` 状态（`injected` / `pending` / `system_host` / `wow64` / `restricted` / `signed_only` / `open_failed` / `failed`），其中 `system_host`（`System32\conhost.exe`）不计入 `skip_reasons` 也不展示异常徽标；`[HOOK]` 日志补充进程名与 `win32_error`，并对同类跳过进程按 `(proc_name, result)` 去重降噪（256 键上限）；导入表注入失败时通过 `child_failed` 清除标记并立刻唤醒巡检回退。
- `src/hook/hook_injector.hpp` + `src/hook/pe32_export.hpp`：用 `CreateRemoteThread` + `LoadLibraryW` 注入；针对 32 位（WOW64）进程解析目标进程 PE32 `kernel32.dll` 导出表以注入 `proxyclaw_hook32.dll`（缺少 32 位 DLL 时优雅降级为跳过）。跳过以下进程：
  - 受信任系统控制台宿主 `System32\conhost.exe` / `SysWOW64\conhost.exe`（`system_host`）
  - AppContainer、受限令牌（`IsTokenRestricted`）、低完整性进程，以及 `#ifdef _WIN64` 下 `process_can_access_dll`（`AccessCheck`）判定目标令牌对 DLL 路径缺少读取/执行权限的进程（`restricted`，解决 Codex Windows Sandbox 等在用户私人目录的 DLL 拒绝访问问题）
  - 只允许加载微软签名模块的进程（`signed_only`）
- `src/hook/hook_flow_table.hpp` + `hook_acceptor.hpp` + `hook_udp_table.hpp` + `hook_udp_relay.hpp`：TCP 本地回环中继（IPv4/IPv6 各一个）通过 `relay_through_proxy` 走 SOCKS5（端口 53 走 `DnsResolver`）；UDP 为每个 `(family, app_port, dst, dst_port)` 流绑定独立回环中继端口并复用 `Socks5UdpManager`（端口 53 走 `DnsResolver`，其余载荷字节不改写）。`/api/tcp` 与 `/api/udp` 均通过 `DecisionLog` 还原真实目标地址与 `PROXIED` 状态。
- `src/hook_dll/`：双架构产出 `proxyclaw_hook64.dll`（x64）与 `proxyclaw_hook32.dll`（Win32），导出 `DetourFinishHelperProcess @1`。
  - 用 Detours hook：`connect`、`WSAConnect`、`sendto`、`WSASendTo`、`WSASendMsg`、`recvfrom`、`WSARecvFrom`、`WSAGetOverlappedResult`、`GetQueuedCompletionStatus(Ex)`、ConnectEx / WSASendMsg / WSARecvMsg 扩展函数体（经 `WSAIoctl` 找到后原地 detour，注入前已缓存的指针也会生效）、`getpeername`、`closesocket`、`CreateProcessInternalW`（`carry_into_child` 亦跳过 `System32\conhost.exe`），以及独立事务中的 `getaddrinfo` / `GetAddrInfoW` / `GetAddrInfoExW` 与 `freeaddrinfo` / `FreeAddrInfoW` / `FreeAddrInfoExW` / `FreeAddrInfoEx`（按指针去重兼容 `/OPT:ICF`）。
  - 同架构子进程通过 `DetourUpdateProcessWithDll` 注入，跨架构子进程（`x64 <-> WOW64`）通过 `DetourProcessViaHelperW` 交由匹配位数的 `rundll32.exe` 助手完成导入表注入。
  - 显式绑定非回环网卡 IP 的 socket 直接放行直连；ProxyClaw 不在、超时或出错时一律直连（fail-open）；被代理进程上游代理故障时 DNS 走 fail-closed 防泄漏。
- Detours 固定在提交 `1dbd4ea2`（MIT），由 `scripts/prepare_release_deps.py` 下载并校验 SHA256。CMake 通过 `PROXYCLAW_DETOURS_DIR` 指定路径，x64 与 Win32（`-DPROXYCLAW_HOOK32_ONLY=ON`）均启用 `/W4` 构建。

### 覆盖范围

- 覆盖：64 位与 32 位（WOW64）进程的 TCP、UDP（IPv4 与 IPv6）以及按进程 DNS（`getaddrinfo` 系列 API + UDP/TCP:53）。
- 不覆盖：
  - AppContainer / 受限令牌沙盒进程、因私人目录 ACL 无法读取 DLL 的沙盒进程，以及只允许加载微软签名模块的进程（界面明确标示跳过原因）、显式绑定非回环网卡 IP 的 socket
  - 直接走 syscall 的程序
  - 注入完成前已经建立的连接

### 测试

- 单测：`dns_core_tests`、`dns_manager_tests`、`hook_flow_table_tests`（含 `inject_tracker`、`pe32_export`、`udp_relay_index`、`system_host` 与 `process_can_access_dll`）、`hook_pipe_server_tests`（含 `concurrent_burst_retries_pipe_busy`）、`decision_log_tests`、`connection_rows_tests`、`proxy_probe_tests`、`latency_histogram_tests`、`resource_caps_tests`、`process_info_cache_tests`、`diagnostics_tests`、`log_tail_test`（含 UTF-8 透传与 GBK 转码）、`components_tests`（含 RFC 1929 认证、`Tree-inherited` 60 秒聚合、`prefetch_live_chain`、`classify_relay_pipe_error`）。
- 端到端：`tests/e2e_hook_mode.py`（配合 32 位 `hook32_probe.exe`）与 `tests/e2e_rule_policy.py`、`tests/e2e_api_test.py`，在 CI 的 elevated runner 上跑，覆盖 64/32 位 TCP/UDP、跨架构 `x64 -> WOW64` 子进程注入、双模式按进程 UDP/TCP:53 与 Hook `getaddrinfo`/`GetAddrInfoExW` 真实 IP 解析、免改网卡透明系统 DNS（缓存/白名单直连/断线回落）、非 ASCII 路径启动及脱敏诊断包导出。

### 风险与待办

- 尚未在装有 ESET 等安全软件的真机上验证，注入可能被拦截或报毒。
- 设计参考了 ProxyLane（MIT），已写入 `THIRD_PARTY_NOTICES.md`，没有复制它的代码。
- 运行中免重启热切换已移入暂不计划。

## v0.19.2 自启、日志与中继同步要点

- **UTF-8 编码与日志可读性（`src/core/utf8_utils.hpp`, `src/core/log.hpp`, `src/transport/route_registry.cpp`, `icon_handlers.cpp`）**：`utf8_utils.hpp` 保持零 Quill 依赖（供测试 fake 使用），提供 RFC 3629 UTF-8 校验与 Windows `CP_ACP`/`GetOEMCP()` 回退转码；`make_quill_backend_options()` 配置 `check_printable_char` 放行 UTF-8 多字节字符消除 `\xHH` 乱码；`/api/icon` 显式设 `res.status = 200`；`route_registry` 对 `api_exception` 错误文本做 UTF-8 清洗并用 `nlohmann::json::error_handler_t::replace` 序列化，同时将 `<50 ms` 且 `2xx` 的只读轮询 `GET`（`/api/logs`、`/api/stats`、`/api/icon`、`/api/connections`、`/api/tcp`、`/api/udp`、`/api/processes`）降级为 `DEBUG`（保留全部变更写操作、慢请求与异常响应在 `INFO`/`WARN`）。
- **进程树与规则日志降噪（`src/domain/process_tree_manager.cpp`, `src/rules/rule_engine_v3.hpp`）**：移除与 `[RULE]` 重复的 `[TreeMgr] Auto-matched` `INFO`（改为 `DEBUG`）；常规 `Sync-resolved` 仅耗时 `>=5 ms` 输出 `INFO`；`Tree-inherited` 按 `(rule_id, exe)` 在 60 秒窗口内聚合折叠（上限 256 键，`set_auto_rules()` 重置），大幅延长 20,000 行诊断包的回溯时长。
- **开机自启 COM 快速路径（`src/services/autostart_service.{hpp,cpp}`）**：`query()` 与 `set(false, ...)` 优先使用 Task Scheduler COM 接口（`CLSID_TaskScheduler` + 手写轻量 RAII 守卫，**禁止 `#include <comdef.h>` / `_bstr_t`** 以免 `/MT` 链接风险）在 `<1 ms` 内无子进程查询或删除任务；建任务与异常兜底继续使用 UTF-8 解码后的 `schtasks.exe`（`FormatMessageW` + `GetOEMCP()`，消除重复错误前缀）。
- **TCP 中继双工收尾（`src/proxy/relay.hpp`）**：双向 `pipe()` 共享 `peer_closing` 标志抑制连带闭合伪警告（半关闭 EOF 不置位），`classify_relay_pipe_error` 将已传输数据（`transferred > 0`）后的常规对端 `RST` 从 `WARN` 降为 `DEBUG` 并统一输出 UTF-8 错误描述。

## 其他未决事项

- **0xD1 蓝屏**：用户机器上 `NETIO.SYS` 出现 0xD1，栈上有 ESET 的 `epfwwfp.sys`，没有 WinDivert 帧。初步判断是 ESET 与 WinDivert 的 WFP 冲突，Hook 模式不加载驱动，作为官方无驱动替代路线已在 v0.17–v0.19 补齐 TCP/UDP/32 位/按进程 DNS，并在 v0.19.2 加固高并发管道与沙盒预检。
- **ROADMAP 下一阶段**：v0.19.2 已全部收口，先通过真机日常使用与一键诊断包收集反馈，再规划下一阶段重点（见 `docs/ROADMAP.md`）。

## 硬性规则

- 不要把 WinDivert 句柄关联到任何 IOCP。WinDivert 2.2.2 的同步调用使用栈上的 OVERLAPPED，这曾导致退出时崩溃（见 PR #4）。
- `/api` 的中间件已经设置了 `no-store`，handler 里不要再写 `Cache-Control`。
- 头文件与 Windows 系统调用始终保持 `<winsock2.h>` 在 `<windows.h>` 之前；`autostart_service.cpp` 不使用 `<comdef.h>`/`_bstr_t`；`utf8_utils.hpp` 不引入 Quill。
- README 中文版和英文版保持同步、保持简短。

## 构建与验证

- 完整构建和所有测试都在 `.github/workflows/release.yml` 里。push / PR 触发构建和测试；推送 `v*` tag 会发布 Release。CI 通过 `actions/cache` 缓存 `.cache/release-deps`（`prepare_release_deps.py --cache-dir`）与 `.cache/vcpkg-archives`（`VCPKG_DEFAULT_BINARY_CACHE`），并对 `cmake --build` 与 `ctest` 启用 `--parallel 4`。
- C++ 头库依赖由根目录 `vcpkg.json` manifest 管理，SDK 依赖（WinDivert / Detours / WebView2）由 `python scripts/prepare_release_deps.py` 准备至 `build/release-deps/`（已移除旧 `scripts/release.py`、`windows-vcpkg` preset、`src/ui/third_party/WebView2/` 与 `WinDivert-2.2.2-A/`，保留 `src/ui/third_party/webview2.nupkg`），Python 测试依赖在根目录 `pyproject.toml` 声明；`CMakeLists.txt` 采用目标级属性（无全局 include/define）并启用 `PROXYCLAW_ENABLE_PCH` 预编译头与 `/MP`；版本常量生成在 `build/generated/` 中；`PROXYCLAW_LIBRARIES` 链接 `ole32 oleaut32 taskschd advapi32`，Hook DLL 与 `hook_flow_table_tests` 链接 `advapi32`。
- 打包统一使用 `scripts/package_local.py`（配合 `tests/test_packaging_scripts.py`）：通过 `--deps-dir`（默认 `build/release-deps`）复制 `licenses/`、排除编译期 `assets/`，并确保产物同时包含 `proxyclaw_hook64.dll` 与 `proxyclaw_hook32.dll`；`scripts/verify.py` 同步覆盖打包单测、无特权回环测试与提权端到端测试。
