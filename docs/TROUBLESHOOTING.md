# 常见问题排查

> **Languages**: [简体中文](TROUBLESHOOTING.md) · [English](TROUBLESHOOTING.en.md)

按用户实际遇到的频率排序，最常见的在前。

---

## 1. 双击没反应 / UAC 没弹 / 打开页面提示 404

**症状**：双击 `proxyclaw.exe` 黑框闪一下就没了，或者窗口打开后显示 `HTTP ERROR 404` / 空白页。

**可能的原因**：

1. **当前账户不是管理员**：ProxyClaw 不能 RunAs 切换权限，必须当前账户本身有 admin 权限。Win+R 输 `whoami /groups | findstr "S-1-5-32-544"` 确认。
2. **缺少 WebView2 Runtime**：Win10 / Win11 自带，但精简版系统或离线环境可能缺。装 [Evergreen Standalone Installer](https://developer.microsoft.com/microsoft-edge/webview2/) 即可。窗口创建失败时会弹出对话框给出浏览器访问地址，代理保持运行直到关闭该对话框。
3. **只拷走了 `proxyclaw.exe`、没带 `frontend/dist`**：解压后的 `frontend/dist` 目录必须和 `proxyclaw.exe` 在一起（绿色便携包请完整解压）。v0.18.1 起全面支持中文及任意 Unicode 安装路径；如遇旧版本在中文路径下 404，请升级到 v0.18.1+。
4. **UAC 被组策略禁用**：检查本机安全策略或域策略里的 UAC 配置，尤其是管理员批准模式相关策略。

**排查**：右键 `proxyclaw.exe` →「以管理员身份运行」，看是否还是闪退。如仍闪退，打开「事件查看器 → Windows 日志 → 应用程序」查看最近的 Application Error 崩溃模块。

## 2. UI 起来了但代理不生效

**症状**：UI 正常，加了规则，但目标应用流量还是直连。

**排查顺序**：

1. **规则开关打开了吗**：新建规则默认关闭，需在「规则」页打开开关。
2. **SOCKS5 后端能用吗**：在「代理」页点击测速按钮。失败会写明卡在哪一步：
   - **连接代理失败**：代理未启动或 `host:port` 错误；
   - **SOCKS5 握手 / 认证失败**：上游不是 SOCKS5，或需要用户名/密码认证——v0.17 起支持 **SOCKS5 RFC 1929 用户名/密码认证**，请在代理组编辑对话框填写 `user` / `password`（注意 HTTP 代理上游仍不支持，保存时会返回 400）；
   - **代理连接目标失败**：代理本身可达，但无法访问测试网址。
3. **进程命中但流量不走代理**：
   - 检查规则的 `Protocol`（TCP / UDP / Both）。注意自 v0.19 起，即使规则仅勾了 `TCP`，被代理进程直发的 **UDP:53 / TCP:53 DNS 查询**也会自动走该进程所属代理组防污染；其他非 53 端口 UDP 流量仍按规则协议控制。
   - 检查是否访问了内网 / 回环地址：`default_exclude_cidrs` 默认排除 `127.0.0.0/8`、`10.0.0.0/8`、`172.16.0.0/12`、`192.168.0.0/16`、`169.254.0.0/16` 以及 IPv6 本地地址（`::1`、`fe80::/10`、`fc00::/7`）。在「网络」页选中连接查看「代理 · 规则」列即可看到每条连接的精确判定原因（如 `规则排除`、`默认内网直连`、`IPv6 已阻断`）。
4. **短命进程（`git` / `curl` / `gh`）偶尔漏代理**：WinDivert 模式下默认启用 TCP SYN 停车（`tcp_syn_parking`）与 UDP 首包停车（`udp_first_packet`）。在「设置 → 引擎状态」或一键导出诊断包中查看 `tcp_syn_parking` 与 `decisions`：
   - `parking.released_by_watchdog` 持续增长表示判定来不及，可把 `log_level` 调到 `debug` 观察 `[TreeMgr] Sync-resolved` 耗时；
   - 如怀疑停车引起兼容性问题，可在 `proxyclaw.json` 中临时配置 `"tcp_syn_parking": { "enabled": false }` 后重启排查。
5. **IPv6 导致连接超时或走直连**：默认 `ipv6.mode` 为 `block`（被代理进程的非本地 IPv6 流量立即回 RST / 丢弃，且对其 `AAAA` DNS 查询返回空应答以快速回落 IPv4）。若你的 SOCKS5 上游支持 IPv6 出口，可在设置中改为 `proxy` 并点击代理组 IPv6 探测；上游无 IPv6 出口时会自动在 5 分钟内回落为 `block` 避免卡顿。

## 3. Hook 模式（无驱动模式）相关问题（v0.17+）

如果不便加载内核驱动 WinDivert（例如受反作弊、企业终端策略或禁用驱动签名环境限制），可在「设置 → 拦截模式」切到 **Hook 模式**（需重启生效），全程不加载 `WinDivert64.sys`。

**常见现象与排查**：

1. **某进程无法被 Hook（显示跳过或未注入）**：打开「设置 → 引擎状态」查看 Hook 跳过分类计数，或在「网络」页进程旁查看跳过提示：
   - **沙盒跳过（`restricted`）**：AppContainer、受限令牌（`IsTokenRestricted`）或低完整性进程（部分浏览器渲染进程、UWP 沙盒、受限 CLI 沙盒），以及目标进程令牌对 ProxyClaw DLL 路径缺少读取/执行 ACL 权限时，会被标记为 `restricted` 并跳过用户态 DLL 注入；
   - **仅签名跳过（`signed_only`）**：启用了 `ProcessSignaturePolicy`（Microsoft / Store Signed Only）或 PPL 保护的进程会拒绝加载未签名 DLL；
   - **系统控制台宿主（`System32\conhost.exe`）**：v0.19.2 起自动跳过（`system_host`），不计入 `skip_reasons` 统计或异常提示；
   - **32 位进程（WOW64）**：v0.17 起已通过 `proxyclaw_hook32.dll` 原生支持 32 位进程与子进程链（请确认便携包目录下同时存在 `proxyclaw_hook64.dll` 与 `proxyclaw_hook32.dll`）；
   - **注入失败（`failed` / `open_failed`）**：常见于杀软拦截 `CreateRemoteThread` 或 `LoadLibraryW`，可将 ProxyClaw 目录加入白名单，并在 `proxyclaw.log` 中查看 `[HOOK] ... win32_error=...` 定位具体系统错误码。
2. **沙盒化 CLI 子进程被标为 `restricted`（如 Codex Windows Sandbox，v0.19.2+）**：
   - **原因**：当 ProxyClaw 放在**用户私人目录**（如桌面 `%USERPROFILE%\Desktop` 或 `下载`）时，该目录的 NTFS ACL 通常只授予当前完整用户令牌、Administrators 和 SYSTEM 读取权限，会拒绝沙盒子进程所持的受限令牌（restricted token）读取 `proxyclaw_hook64.dll` / `proxyclaw_hook32.dll`。自 v0.19.2 起，ProxyClaw 会在注入前通过 `IsTokenRestricted` 与目标进程令牌对 DLL 路径的 `AccessCheck` 读取/执行权限预检，提前将无法读取 DLL 的沙盒进程识别为 `restricted`（沙盒跳过），避免反复触发远端 `LoadLibraryW` 拒绝访问失败。
   - **建议**：若沙盒化 CLI 子进程需要 Hook DLL 注入，请将 ProxyClaw 便携目录放在**所有本地用户可读的路径**（例如 `D:\Tools\ProxyClaw`；若同时需要开启「开机自启」，请放到同样对普通用户可读且仅管理员可写的 `C:\Program Files\ProxyClaw`）。注意：若沙盒自身基于强制受限令牌（`IsTokenRestricted`）或 AppContainer 隔离，Hook 模式仍会按安全边界将其标为 `restricted` 并保持直连；如需对强隔离沙盒内的 CLI 子进程也走代理，请切回 **WinDivert 模式**（内核层按进程/套接字拦截，无需向目标进程注入 DLL）。
3. **Hook 模式下的 DNS 解析（v0.19+）**：
   - 被代理进程的 `getaddrinfo` / `GetAddrInfoW` / `GetAddrInfoExW` 及直发 UDP/TCP:53 均通过命名管道（`\\.\pipe\proxyclaw-hook-dns-v1`）经该进程所属代理组解析真实 IP，不修改系统网卡 DNS；
   - 内网单标签名、`.local` / `.lan` / `.home.arpa` / `.internal` / `.localdomain` 与用户自定义 `dns.bypass_suffixes` 直接走原系统解析；
   - 上游代理不可用时，被代理进程返回解析失败以防 DNS 泄漏；宿主退出或管道不可用时自动 fail-open 恢复原解析。

## 4. WinDivert64.sys 升级时被占用

**症状**：解压新版本 zip 时报错「文件被占用，无法替换 `WinDivert64.sys`」。

**原因**：WinDivert 是内核服务（服务名 `WinDivert`），异常退出后服务可能尚未卸载，导致文件锁住。

```mermaid
flowchart TD
    A[解压报错: WinDivert64.sys 被占用] --> B{任务管理器看 proxyclaw.exe 在不在}
    B -->|在| C[退出 ProxyClaw: 托盘菜单退出<br/>或任务管理器结束进程]
    C --> D[重试解压]
    D --> E{是否成功}
    E -->|是| F[完成]
    E -->|否| G[走 sc 路径]
    B -->|不在| G
    G --> H[管理员 PowerShell 执行:<br/>sc.exe stop WinDivert<br/>sc.exe delete WinDivert]
    H --> I[重试解压]
    I --> F
```

在**管理员 PowerShell** 中执行：

```powershell
sc.exe stop WinDivert
sc.exe delete WinDivert
```

`sc.exe` 显式带 `.exe` 是为了避免与 PowerShell 的 `Set-Content` 别名冲突。`delete` 仅从 SCM 注销服务，不会删除磁盘文件，下次启动 `proxyclaw.exe` 会自动重新注册。

## 5. DNS 防污染与解析异常（v0.19 免改网卡架构）

v0.19 起，ProxyClaw **不再修改 Windows 网卡 DNS 配置**（不再写入 `127.0.0.2`），彻底消除了强杀残留或代理断开拖垮整机网络的问题：

- **被代理进程自身 DNS（WinDivert & Hook 双模式默认始终开启）**：拦截被代理进程的 UDP:53 / TCP:53（及 Hook 模式的 `getaddrinfo*`），走该进程所属代理组转发至 `dns.upstream_host:53`（默认 `8.8.8.8:53`，支持 SOCKS5 UDP + 自动 TCP 回落与 TTL 缓存）。上游代理不可用时返回失败以防 DNS 泄漏，退出 ProxyClaw 即恢复直连。
- **系统 DNS 防污染（WinDivert 模式可选开关，默认关闭）**：在「设置 → 网络 → 系统 DNS 防污染」开启后，通过 WinDivert 透明拦截 Windows `Dnscache` 服务的 UDP:53 查询（完全不改网卡配置），命中内置内网后缀或自定义 `dns.bypass_suffixes` 直接放行本地原 DNS；**上游代理不可达时自动无缝回落本地原 DNS**（设置页与引擎状态卡片会显示「回落本地」提示，代理恢复后自动切回），不会造成整机断网。
- **内网 / 公司域名走错了代理**：在「设置 → 网络 → 系统 DNS 防污染 → 直连后缀（`dns.bypass_suffixes`）」中添加域名后缀（如 `corp.example, internal.net`，支持逗号或换行分隔），实时生效无需重启。
- **上游 `8.8.8.8:53` 不可达**：若你的代理出口屏蔽 `8.8.8.8`，在设置中将上游改为 `1.1.1.1` 或其他可达的 IPv4 DNS 服务器。
- **从旧版本（v0.18 及以前）升级后网卡仍残留 `127.0.0.2`**：v0.19 启动时仍会自动检测并恢复历史 `dns_state.json` 备份；若旧文件已丢失，可在「控制面板 → 网络和共享中心 → 更改适配器设置 → 网卡属性 → IPv4」手动切回「自动获得 DNS 服务器地址」。

## 6. 查看日志与一键导出诊断包（v0.18+）

- **实时日志**：位于 `proxyclaw.exe` 同目录的 `proxyclaw.log`；在「设置 → 日志级别」切换到 `debug` 立即生效，无需重启。自 v0.19.2 起，日志直接保留 UTF-8 中文路径与进程名（消除 `\xHH` 转义乱码），将 `<50 ms` 的 `2xx` 只读轮询接口、`<5 ms` 常规进程树解析与已传数据后的常规对端 `RST` 降级为 `debug`，并按 60 秒窗口折叠重复 `Tree-inherited` 匹配，大幅延长 20,000 行诊断包的有效回溯时长。
- **一键导出诊断包**：在「设置 → 引擎状态」点击 **导出诊断包**（`GET /api/diagnostics/export`），自动打包 `summary.json`（运行态统计、DNS/Hook/资源上限计数、进程与连接摘要）、**已自动脱敏的 `config.sanitized.json`**（SOCKS5 密码自动替换为 `[REDACTED]`）以及最新日志，适合直接附在 Issue 中排查。

**常见日志关键词**：

| 关键词 | 含义 | 通常原因 |
|---|---|---|
| `WinDivertOpen failed` | 驱动打开失败 | 未以管理员运行、驱动被安全软件拦截或可改用 Hook 模式 |
| `socks5 handshake failed` / `auth failed` | 上游 SOCKS5 连接或认证失败 | 代理地址端口错误、未启动、或用户名密码不匹配 |
| `bind 18080 failed` | 管理 API 端口被占用 | 已有另一个 ProxyClaw 实例运行，或其他程序占用 `18080` |
| `ETW session creation failed` | 进程监控启动失败 | 权限不足，或同名 ETW 会话冲突 |
| `Upstream proxy unreachable; system DNS failing open` | 系统 DNS 已自动回落本地 | 默认代理组暂时离线，本地 DNS 接管避免断网，代理恢复后自动恢复 |

## 7. 反馈问题时建议提供

1. 点击「设置 → 引擎状态 → **导出诊断包**」获取脱敏 ZIP（已包含版本、统计、脱敏配置与日志，先切到 `debug` 级别复现一次效果最好）；
2. 操作系统版本（Win10 / Win11 及内部版本号）与拦截模式（WinDivert / Hook）；
3. 具体复现步骤及是否稳定复现。

[在 GitHub 提交 Issue](https://github.com/906222304/proxyclaw/issues/new)。

## 8. 无法开启「登录 Windows 后自动启动」

**症状**：设置页该开关灰掉，提示当前目录普通用户可写；或已有任务旁显示黄色提权风险警告。

**原因**：开机自启通过计划任务以管理员权限免 UAC 启动。如果安装目录（或其中的 DLL、`frontend/dist`、上级目录）允许普通权限修改，任意普通程序都能替换文件实现静默提权。因此仅当目录与文件仅限 `Administrators` / `SYSTEM` / `TrustedInstaller` 写入时才允许开启（`下载`、`桌面`、`D:\工具` 通常不满足）。

**解决**：
1. 用管理员权限将整个 ProxyClaw 目录移到 `C:\Program Files\ProxyClaw`；
2. 从新位置启动后重新开启该开关（已有旧任务先关再开即可重建）。

## 9. 环境变量 `PROXYCLAW_DEV_URL` / `PROXYCLAW_API_TOKEN` / `WEBVIEW2_*` 不生效

正式版（Release 构建）默认忽略并清除上述开发/测试环境变量，防止低权限进程通过 HKCU 环境变量劫持管理员权限的 WebView2 窗口或预设 API 凭证。开发或运行自动化测试时，在**管理员命令行**显式传入 `--dev-hooks` 即可启用（例如 `proxyclaw.exe --dev-hooks`）。Debug 构建默认启用。

## 10. 控制台模式

无窗口运行时（控制台构建或 Debug 构建），ProxyClaw 会持续运行直到按 `Ctrl+C` 或关闭控制台窗口，退出时按顺序安全卸载拦截层（WinDivert `Shutdown → join → Close` 或 Hook 管道停止）。
