/**
 * One settings content width, owned by the SettingsPage frame (owner decision
 * D3): no settings page sets its own width or opts into a wider column.
 */
import { readdirSync, readFileSync, statSync } from 'node:fs'
import { join } from 'node:path'
import { describe, expect, it } from 'vitest'

const SRC = join(__dirname, '../../../..')

function files(dir: string, out: string[] = []): string[] {
  for (const name of readdirSync(dir)) {
    const full = join(dir, name)
    if (statSync(full).isDirectory()) {
      if (name !== '__tests__' && name !== 'node_modules') files(full, out)
    } else if (full.endsWith('.tsx')) out.push(full)
  }
  return out
}

describe('settings page width', () => {
  it('no SettingsPage passes `wide`', () => {
    const bad = files(SRC).filter((f) =>
      /<SettingsPage\b[^>]*?(\swide(\s|\/|>|=))/.test(readFileSync(f, 'utf8'))
    )
    expect(bad.map((f) => f.replace(SRC, ''))).toEqual([])
  })

  it('"nothing yet" in a section or list is the shared EmptyState, not a bare sentence (D4)', () => {
    const KEYS: Array<[string, string]> = [
      ['app/(dashboard)/settings/members/page.tsx', 'org.membersPage.noRequests'],
      [
        'features/support-access/components/support-access-settings.tsx',
        'supportAccess.history.empty',
      ],
      ['features/scan-windows/components/overrides-section.tsx', 'scanWindows.override.none'],
      ['features/mcp-oauth/components/org-clients-card.tsx', 'mcp.orgClients.none'],
    ]
    for (const [file, key] of KEYS) {
      const src = readFileSync(join(SRC, file), 'utf8')
      const at = src.indexOf(`'${key}'`)
      expect(at, `${key} in ${file}`).toBeGreaterThan(0)
      expect(src.slice(Math.max(0, at - 200), at), `${key} is inside an EmptyState`).toContain(
        '<EmptyState'
      )
    }
  })
})
