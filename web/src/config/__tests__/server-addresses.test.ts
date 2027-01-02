/**
 * The addresses the server puts into notices, e-mails and CI job logs name a
 * page and often a tab, a view or a filter of it. The server's own test
 * (server/pkg/weblink/addresses_test.go) checks each address against
 * query_values.json; this one checks that file against the pages, so a tab
 * that is renamed here fails until the server's address moves with it.
 */
import { describe, expect, it } from 'vitest'
import { readFileSync, readdirSync } from 'node:fs'
import { join, resolve } from 'node:path'

import { canonicalCICDSearch, cicdTab } from '@/features/ci-runners/components/ci-cd-integration'
import { isChangeView } from '@/features/asset-changes'

const SRC = resolve(__dirname, '../..')
const SERVER = resolve(SRC, '../../server')
const known = JSON.parse(
  readFileSync(join(SERVER, 'pkg/weblink/query_values.json'), 'utf8')
) as Record<string, Record<string, string[]>>

function sources(path: string): string {
  const full = join(SRC, path)
  if (/\.[a-z]+$/.test(path)) return readFileSync(full, 'utf8')
  return readdirSync(full)
    .filter((f) => f !== '__tests__')
    .map((f) => sources(join(path, f)))
    .join('\n')
}

/** Where each page reads its address from. */
const READS: Record<string, string[]> = {
  '/assets': ['features/assets/lib/inventory-url.ts', 'features/shared/lib/out-of-scope.ts'],
  '/assets/changes': ['app/(dashboard)/(discovery)/assets/changes/page.tsx'],
  '/attack-surface/changes': ['features/attack-surface/components/easm-changes.tsx'],
  '/campaigns': ['features/campaigns/components/campaign-list.tsx'],
  '/ci-cd': ['features/ci-runners/components'],
  '/emerging-threats': ['features/emerging-threats/url-filters.ts'],
  '/exposures': ['app/(dashboard)/(discovery)/exposures/page.tsx'],
  '/findings': ['app/(dashboard)/findings/page.tsx', 'features/findings/lib'],
  '/findings/imports': ['features/findings/components/receipt-history.tsx'],
  '/leave': ['app/(auth)/leave/page.tsx'],
  '/login': ['app/(auth)', 'features/auth'],
  '/remediation/tasks': [
    'features/remediation-hub/components/tasks-view.tsx',
    'features/remediation-hub/components/task-views.ts',
  ],
  '/sensors': ['features/sensors/components/sensors-section.tsx'],
  '/settings/ai': ['app/(dashboard)/settings/ai/page.tsx'],
  '/settings/ai/actions': ['app/(dashboard)/settings/ai/actions/page.tsx'],
  '/settings/ai/knowledge': ['features/ai-knowledge/components/knowledge-workspace.tsx'],
  '/settings/mcp': ['app/(dashboard)/settings/mcp/page.tsx'],
  '/settings/sign-in': ['features/organization/components/sign-in-settings.tsx'],
}

/** The filters GET /findings documents: the findings page passes them on. */
function findingFilters(): Set<string> {
  const doc = readFileSync(
    join(SERVER, 'internal/infra/http/handler/vulnerability_handler.go'),
    'utf8'
  )
  const end = doc.indexOf('/findings [get]')
  const start = doc.lastIndexOf('\nfunc ', end)
  return new Set([...doc.slice(start, end).matchAll(/@Param\s+(\S+)\s+query/g)].map((m) => m[1]))
}

/** Tab and view values a page decides with a function, asked directly. */
const VALUE: Record<string, (value: string) => boolean> = {
  '/ci-cd tab': (v) => cicdTab(v) === v && canonicalCICDSearch(`tab=${v}`) === null,
  '/ci-cd view': (v) => cicdTab('', v) === v,
  '/assets/changes view': (v) => isChangeView(v),
}

describe('addresses the server sends', () => {
  it('knows where every page of the list reads its address', () => {
    expect(Object.keys(known).filter((p) => !READS[p])).toEqual([])
  })

  for (const [page, params] of Object.entries(known)) {
    it(`${page} reads what the server puts into its address`, () => {
      const code = READS[page].map(sources).join('\n')
      const filters = page === '/findings' ? findingFilters() : new Set<string>()
      for (const [name, values] of Object.entries(params)) {
        const read =
          filters.has(name) ||
          new RegExp(`['"\`]${name}['"\`]|\\b${name}:|\\bquery\\.${name}\\b`).test(code)
        expect(read, `${page} does not read ?${name}=`).toBe(true)
        if (!['tab', 'view', 'section'].includes(name)) continue
        for (const v of values.filter((x) => x !== '*')) {
          const ask = VALUE[`${page} ${name}`]
          const ok = ask ? ask(v) : new RegExp(`'${v}'|\\b${v}:`).test(code)
          expect(ok, `${page} has no ${name} "${v}"`).toBe(true)
        }
      }
    })
  }

  it('sees a tab that is gone', () => {
    expect(VALUE['/ci-cd tab']('setup')).toBe(false)
    expect(VALUE['/ci-cd view']('settings')).toBe(false)
  })
})
