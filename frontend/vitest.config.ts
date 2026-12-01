import fs from 'node:fs'
import path from 'node:path'
import { defineConfig } from 'vitest/config'

function resolveVersionFile(): string {
  const candidates = [
    process.env.PROXYCLAW_VERSION_FILE,
    path.resolve(__dirname, '../build/generated/frontend/version.ts'),
  ].filter((p): p is string => Boolean(p))
  for (const candidate of candidates) {
    const resolved = path.resolve(candidate)
    if (fs.existsSync(resolved)) return resolved
  }
  return path.resolve(__dirname, './src/version.fallback.ts')
}

export default defineConfig({
  resolve: {
    alias: [
      { find: '@/version', replacement: resolveVersionFile() },
      { find: '@', replacement: path.resolve(__dirname, './src') },
    ],
  },
  test: {
    include: ['src/**/*.test.{ts,tsx}'],
    // DOM-dependent files opt in with `// @vitest-environment jsdom`.
    environment: 'node',
  },
})
