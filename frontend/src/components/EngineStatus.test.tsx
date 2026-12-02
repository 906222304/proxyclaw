// @vitest-environment jsdom
import { QueryClientProvider } from '@tanstack/react-query'
import { act } from 'react'
import { createRoot, type Root } from 'react-dom/client'
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest'
import { createQueryClient } from '@/api/queries'
import { ConfigEditor } from '@/components/ConfigEditor'
import { TooltipProvider } from '@/components/ui/tooltip'

let routes: Record<string, unknown>
let putCalls: { url: string; body: unknown }[]
let root: Root
let host: HTMLDivElement

beforeEach(() => {
  ;(globalThis as { IS_REACT_ACT_ENVIRONMENT?: boolean }).IS_REACT_ACT_ENVIRONMENT = true
  putCalls = []
  vi.stubGlobal('ResizeObserver', class { observe() {} unobserve() {} disconnect() {} })
  vi.stubGlobal('matchMedia', (q: string) => ({ matches: false, media: q, addEventListener() {}, removeEventListener() {}, addListener() {}, removeListener() {} }))
  vi.stubGlobal('fetch', vi.fn(async (url: string, init?: RequestInit) => {
    const path = url.split('?')[0]!
    if (init?.method === 'PUT') {
      putCalls.push({ url: path, body: init.body ? JSON.parse(String(init.body)) : null })
      return new Response('', { status: 200 })
    }
    return new Response(JSON.stringify(routes[path] ?? {}), { status: 200 })
  }))
  host = document.createElement('div')
  document.body.appendChild(host)
})

afterEach(() => {
  act(() => root.unmount())
  host.remove()
  vi.unstubAllGlobals()
})

const flush = () => act(async () => { await new Promise(r => setTimeout(r, 20)) })

async function render() {
  root = createRoot(host)
  act(() => root.render(
    <QueryClientProvider client={createQueryClient()}>
      <TooltipProvider><ConfigEditor /></TooltipProvider>
    </QueryClientProvider>,
  ))
  await flush()
}

describe('EngineStatusCard and config import', () => {
  const baseConfig = { version: 2, ui: { close_to_tray: true }, log_level: 'info', dns: { enabled: false } }

  it('shows WinDivert driver failure, per-layer badges, DNS recovery failure, and decision counts', async () => {
    routes = {
      '/api/config': baseConfig,
      '/api/autostart': { enabled: false, start_minimized: false, location_trusted: true },
      '/api/stats': {
        hijacked_pids: 0,
        auto_rules_count: 2,
        tree_ready: true,
        process_count: 142,
        dns: { state: 'off', recovery: 'failed' },
        interception: {
          mode: 'windivert',
          active: false,
          error: 'windivert_driver_failed',
          layers: {
            tcp_socket: false,
            tcp_network: false,
            tcp_v6: false,
            udp_socket: false,
            udp_network: false,
          },
        },
        decisions: { written: 128, dropped: 3, capacity: 4096 },
      },
    }
    await render()

    const card = host.querySelector('[data-testid="engine-status-card"]')!
    expect(card.textContent).toContain('启动失败')
    expect(card.textContent).toContain('142 个运行中进程')

    const err = host.querySelector('[data-testid="engine-interception-error"]')
    expect(err?.textContent).toContain('WinDivert 驱动加载失败')
    expect(err?.textContent).toContain('TCP Socket: 失败')

    const dnsRec = host.querySelector('[data-testid="dns-recovery-failed"]')
    expect(dnsRec?.textContent).toContain('系统 DNS 恢复失败')

    const counts = host.querySelector('[data-testid="decision-counts"]')
    expect(counts?.textContent).toBe('128 / 4096')
    expect(card.textContent).toContain('丢弃 3 条')
  })

  it('shows DNS recovered notice and imports a JSON config file via PUT /api/config', async () => {
    routes = {
      '/api/config': baseConfig,
      '/api/autostart': { enabled: false, start_minimized: false, location_trusted: true },
      '/api/stats': {
        hijacked_pids: 3,
        auto_rules_count: 1,
        tree_ready: true,
        process_count: 90,
        dns: { state: 'running', listen: '127.0.0.2:53', recovery: 'recovered' },
        interception: {
          mode: 'windivert',
          active: true,
          layers: {
            tcp_socket: true,
            tcp_network: true,
            tcp_v6: true,
            udp_socket: true,
            udp_network: true,
          },
        },
        decisions: { written: 15, dropped: 0, capacity: 4096 },
      },
    }
    await render()

    expect(host.querySelector('[data-testid="engine-interception-error"]')).toBeNull()
    expect(host.querySelector('[data-testid="dns-recovery-recovered"]')?.textContent).toContain('自动恢复')

    const input = host.querySelector<HTMLInputElement>('input[type="file"][aria-label="选择配置文件"]')!
    const imported = { version: 2, log_level: 'debug', proxy_groups: [{ id: 0, name: 'Default', type: 'socks5', host: '127.0.0.1', port: 1080 }] }
    const file = new File([JSON.stringify(imported)], 'backup.json', { type: 'application/json' })
    Object.defineProperty(file, 'text', { value: async () => JSON.stringify(imported) })
    Object.defineProperty(input, 'files', { value: [file], configurable: true })

    act(() => {
      input.dispatchEvent(new Event('change', { bubbles: true }))
    })
    await flush()

    expect(putCalls).toHaveLength(1)
    expect(putCalls[0]).toEqual({ url: '/api/config', body: imported })
  })

  it('shows Hook mode injected and skip-reason breakdown badges', async () => {
    routes = {
      '/api/config': { ...baseConfig, interception: { mode: 'hook' } },
      '/api/autostart': { enabled: false, start_minimized: false, location_trusted: true },
      '/api/stats': {
        hijacked_pids: 5,
        auto_rules_count: 1,
        tree_ready: true,
        process_count: 80,
        dns: { state: 'off' },
        interception: {
          mode: 'hook',
          active: true,
          hook: {
            injected: 3,
            live_injected: 2,
            inject_skipped: 2,
            inject_failed: 1,
            skip_reasons: { wow64: 0, restricted: 1, signed_only: 1, open_failed: 0, failed: 1 },
          },
        },
        decisions: { written: 12, dropped: 0, capacity: 4096 },
      },
    }
    await render()

    const summary = host.querySelector('[data-testid="engine-hook-summary"]')
    expect(summary?.textContent).toContain('已注入 2')
    expect(summary?.textContent).toContain('沙盒跳过 1')
    expect(summary?.textContent).toContain('仅签名跳过 1')
    expect(summary?.textContent).toContain('注入失败 1')
    expect(summary?.textContent).not.toContain('32位跳过')
  })

  it('exports sanitized diagnostics bundle ZIP from /api/diagnostics/export', async () => {
    routes = {
      '/api/config': baseConfig,
      '/api/autostart': { enabled: false, start_minimized: false, location_trusted: true },
      '/api/stats': {
        hijacked_pids: 0,
        auto_rules_count: 0,
        tree_ready: true,
        process_count: 50,
        dns: { state: 'off' },
        interception: { mode: 'windivert', active: true },
        decisions: { written: 0, dropped: 0, capacity: 4096 },
      },
    }
    const diagCalls: string[] = []
    vi.stubGlobal('fetch', vi.fn(async (url: string) => {
      const path = url.split('?')[0]!
      if (path === '/api/diagnostics/export') {
        diagCalls.push(path)
        return new Response(new Uint8Array([0x50, 0x4b, 0x05, 0x06]), {
          status: 200,
          headers: {
            'Content-Type': 'application/zip',
            'Content-Disposition': 'attachment; filename="proxyclaw-diagnostics-20261126-120000.zip"',
          },
        })
      }
      return new Response(JSON.stringify(routes[path] ?? {}), { status: 200 })
    }))

    const createObjectURL = vi.fn(() => 'blob:mock-diag')
    const revokeObjectURL = vi.fn()
    Object.defineProperty(URL, 'createObjectURL', { value: createObjectURL, configurable: true })
    Object.defineProperty(URL, 'revokeObjectURL', { value: revokeObjectURL, configurable: true })
    let downloadedName = ''
    const clickSpy = vi.spyOn(HTMLAnchorElement.prototype, 'click').mockImplementation(function (this: HTMLAnchorElement) {
      downloadedName = this.download
    })

    try {
      await render()
      const btn = host.querySelector<HTMLButtonElement>('[data-testid="export-diagnostics-btn"]')!
      expect(btn).not.toBeNull()
      act(() => { btn.click() })
      await flush()

      expect(diagCalls).toEqual(['/api/diagnostics/export'])
      expect(createObjectURL).toHaveBeenCalledTimes(1)
      expect(revokeObjectURL).toHaveBeenCalledWith('blob:mock-diag')
      expect(downloadedName).toBe('proxyclaw-diagnostics-20261126-120000.zip')
    } finally {
      clickSpy.mockRestore()
    }
  })

  it('renders DNS failure banner below the row so the switch stays clickable in Hook mode', async () => {
    routes = {
      '/api/config': { ...baseConfig, interception: { mode: 'hook' }, dns: { enabled: true, mode: 'transparent', upstream_host: '8.8.8.8' } },
      '/api/autostart': { enabled: false, start_minimized: false, location_trusted: true },
      '/api/stats': {
        hijacked_pids: 1,
        auto_rules_count: 1,
        tree_ready: true,
        process_count: 80,
        dns: { state: 'failed', error: 'windivert_required' },
        interception: { mode: 'hook', active: true },
        decisions: { written: 5, dropped: 0, capacity: 4096 },
      },
    }
    await render()

    const dnsSwitch = host.querySelector<HTMLButtonElement>('[role="switch"][aria-label="系统 DNS 防污染"]')!
    const status = host.querySelector('[data-testid="dns-status"]')!
    expect(dnsSwitch).not.toBeNull()
    expect(status).not.toBeNull()
    expect(status.getAttribute('role')).toBe('alert')
    expect(status.textContent).toContain('透明系统 DNS 仅支持 WinDivert 模式')
    // Must not share the right-hand Row control slot with the Switch (which crushed the title and clipped the switch).
    expect(dnsSwitch.parentElement?.contains(status)).toBe(false)
    // Existing enabled toggle must remain clickable so the user can turn it off.
    expect(dnsSwitch.disabled).toBe(false)

    act(() => { dnsSwitch.click() })
    await flush()

    expect(putCalls).toHaveLength(1)
    expect((putCalls[0]!.body as { dns: { enabled: boolean } }).dns.enabled).toBe(false)
  })

  it('disables turning on WinDivert-only system DNS while already in Hook mode with DNS off', async () => {
    routes = {
      '/api/config': { ...baseConfig, interception: { mode: 'hook' }, dns: { enabled: false, mode: 'transparent' } },
      '/api/autostart': { enabled: false, start_minimized: false, location_trusted: true },
      '/api/stats': {
        hijacked_pids: 0,
        auto_rules_count: 0,
        tree_ready: true,
        process_count: 60,
        dns: { state: 'off' },
        interception: { mode: 'hook', active: true },
        decisions: { written: 0, dropped: 0, capacity: 4096 },
      },
    }
    await render()

    const dnsSwitch = host.querySelector<HTMLButtonElement>('[role="switch"][aria-label="系统 DNS 防污染"]')!
    expect(dnsSwitch.disabled).toBe(true)
    expect(host.querySelector('[data-testid="dns-status"]')).toBeNull()
    expect(host.textContent).toContain('Hook 模式下被代理进程已自动按进程接管 DNS')
  })

  it('renders interception status outside the Select control slot and allows pre-enabling DNS when switching back to WinDivert', async () => {
    routes = {
      '/api/config': { ...baseConfig, interception: { mode: 'windivert' }, dns: { enabled: false, mode: 'transparent' } },
      '/api/autostart': { enabled: false, start_minimized: false, location_trusted: true },
      '/api/stats': {
        hijacked_pids: 0,
        auto_rules_count: 0,
        tree_ready: true,
        process_count: 60,
        dns: { state: 'off' },
        interception: { mode: 'hook', active: true },
        decisions: { written: 0, dropped: 0, capacity: 4096 },
      },
    }
    await render()

    const selectTrigger = host.querySelector('[aria-label="拦截方式"]')!
    const status = host.querySelector('[data-testid="interception-status"]')!
    expect(status.textContent).toContain('重启 ProxyClaw 后生效')
    expect(selectTrigger.parentElement?.contains(status)).toBe(false)

    const dnsSwitch = host.querySelector<HTMLButtonElement>('[role="switch"][aria-label="系统 DNS 防污染"]')!
    expect(dnsSwitch.disabled).toBe(false)
  })

  it('shows active per-process DNS badge and live resolver/Hook counts when system DNS is off', async () => {
    routes = {
      '/api/config': { ...baseConfig, interception: { mode: 'hook' }, dns: { enabled: false, mode: 'transparent' } },
      '/api/autostart': { enabled: false, start_minimized: false, location_trusted: true },
      '/api/stats': {
        hijacked_pids: 10,
        auto_rules_count: 3,
        tree_ready: true,
        process_count: 120,
        dns: { state: 'off', mode: 'transparent', cache_hits: 0, proxied: 0, bypassed: 0, fallback_count: 0 },
        dns_resolver: {
          cache_entries: 59,
          cache_capacity: 4096,
          cache_hits: 278,
          proxied_udp: 132,
          proxied_tcp: 9,
          bypassed: 0,
          blocked_aaaa: 264,
          failed: 1,
          tcp_fallbacks: 10,
        },
        interception: {
          mode: 'hook',
          active: true,
          hook: {
            injected: 118,
            live_injected: 53,
            dns_pipe_requests: 264,
            dns_resolve_proxied: 264,
            dns_resolve_bypass: 0,
            dns_resolve_failed: 0,
          },
        },
        decisions: { written: 944, dropped: 0, capacity: 16384 },
      },
    }
    await render()

    const badge = host.querySelector('[data-testid="engine-dns-badge"]')!
    expect(badge.textContent).toBe('按进程运行中')
    const card = host.querySelector('[data-testid="engine-status-card"]')!
    expect(card.textContent).toContain('Hook 解析 264')
    expect(card.textContent).toContain('代理转发 141')
    expect(card.textContent).toContain('缓存命中 278')

    const counts = host.querySelector('[data-testid="dns-stats-counts"]')!
    expect(counts).not.toBeNull()
    expect(counts.textContent).toContain('Hook 解析 264')
    expect(counts.textContent).toContain('代理转发 141')
    expect(counts.textContent).toContain('缓存命中 278')
    expect(counts.textContent).not.toContain('断线回落')
  })
})
