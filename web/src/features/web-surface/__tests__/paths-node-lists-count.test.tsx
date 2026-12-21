import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest'
import { cleanup, render, screen, within } from '@testing-library/react'
import type { WebPathLevel } from '../api/use-web-paths'

/**
 * A node of the path tree that counts N open findings lists them: as its
 * endpoints, or (no endpoint recorded there: a path a scanner requested and
 * no crawl listed) as the findings list. Every node of a site shaped like the
 * report that found the dead end, at the desktop layout (tree and pane, the
 * node and everything below it) and the phone layout (one level: the node's
 * own endpoints and findings, its sub-folders with their counts). The levels
 * come from one list of endpoints and findings, computed the way the server
 * does (the server's own parity is TestFindingsUnder_MatchesCounts and the DB
 * test of ingest); e2e/specs/72-paths-node-lists-count.spec.ts runs the same
 * walk in a browser at 1280 and 390 px.
 */

const state = vi.hoisted(() => ({
  phone: false,
  path: '/',
  level: (() => undefined) as (path: string, here: boolean) => unknown,
}))

vi.mock('../api/use-web-paths', () => ({
  useWebPaths: (_id: string, path: string, _f: unknown, options: { here?: boolean } = {}) => ({
    data: state.level(path, !!options.here),
    error: undefined,
    isLoading: false,
    mutate: vi.fn(),
  }),
}))
vi.mock('@/hooks/use-mobile', () => ({
  useIsMobile: () => state.phone,
  useIsTablet: () => false,
}))
vi.mock('@/hooks/use-url-param', async (orig) => ({
  ...(await orig<typeof import('@/hooks/use-url-param')>()),
  useUrlFilter: (key: string) => (key === 'endpoint' ? ['', vi.fn()] : [state.path, vi.fn()]),
}))
vi.mock('../components/endpoint-sheet', () => ({ EndpointSheet: () => null }))
// A leaf with one endpoint shows that endpoint (its own findings list is
// covered by endpoint-sheet.test.tsx).
vi.mock('../components/endpoint-detail', () => ({
  EndpointDetail: () => <div data-testid="endpoint-pane" />,
}))
vi.mock('../components/origin-web-section', () => ({
  OriginSiteSummary: () => null,
  OriginParametersTable: () => null,
  OriginChangesTable: () => null,
}))
vi.mock('@/features/scans/components/lazy-dialogs', () => ({ LazyScanAssetsDialog: () => null }))

globalThis.ResizeObserver ??= class {
  observe() {}
  unobserve() {}
  disconnect() {}
} as unknown as typeof ResizeObserver

import { OriginPathsTab } from '../components/origin-paths-tab'

const ENDPOINTS = [
  { method: 'GET', path: '/wp-login.php', source: 'crawl' },
  { method: 'ANY', path: '/wp-content/plugins/plugin-c/readme.txt', source: 'dast' },
]
const FINDINGS = [
  ...ENDPOINTS.map((e) => ({ path: e.path, title: `Finding at ${e.path}` })),
  // At paths no endpoint records.
  { path: '/wp-content/plugins/plugin-a/readme.txt', title: 'Outdated plugin A' },
  { path: '/wp-content/plugins/plugin-a/readme.txt', title: 'Plugin A disclosure' },
  { path: '/wp-content/plugins/plugin-b/readme.txt', title: 'Outdated plugin B' },
]

const under = (p: string, node: string) => node === '/' || p === node || p.startsWith(node + '/')

function nodes(): string[] {
  const out = new Set<string>(['/'])
  for (const { path } of [...ENDPOINTS, ...FINDINGS]) {
    const segs = path.split('/').filter(Boolean)
    for (let i = 1; i <= segs.length; i++) out.add('/' + segs.slice(0, i).join('/'))
  }
  return [...out]
}

function counts(node: string) {
  return {
    endpoints: ENDPOINTS.filter((e) => under(e.path, node)).length,
    findings: FINDINGS.filter((f) => under(f.path, node)).length,
  }
}

function level(node: string, here: boolean): WebPathLevel {
  const at = (p: string) => (here ? p === node : under(p, node))
  const children = new Set<string>()
  for (const p of nodes()) {
    if (p === '/' || p === node || !under(p, node)) continue
    const rest = node === '/' ? p.slice(1) : p.slice(node.length + 1)
    children.add(node === '/' ? `/${rest.split('/')[0]}` : `${node}/${rest.split('/')[0]}`)
  }
  const eps = ENDPOINTS.filter((e) => at(e.path))
  const fds = FINDINGS.filter((f) => at(f.path))
  const total = counts(node)
  return {
    path: node,
    totals: {
      recorded: ENDPOINTS.length,
      endpoints: total.endpoints,
      hidden: 0,
      out_of_scope: 0,
      findings: total.findings,
      unrecorded_findings: 0,
      top_severity: 'medium',
      origin_findings: 0,
      capped: false,
    },
    folders: [...children].map((path) => ({
      name: path.split('/').pop() ?? '',
      path,
      param: false,
      ...counts(path),
      out_of_scope: 0,
      top_severity: 'medium',
      has_folders: nodes().some((q) => q.startsWith(path + '/')),
    })),
    folders_truncated: false,
    endpoints: eps.map((e, i) => ({
      id: `ep-${i}`,
      origin_asset_id: 'a1',
      origin: 'https://blog.example.com',
      method: e.method,
      path_template: e.path,
      kind: 'page',
      auth_state: 'unknown',
      in_scope: true,
      state: 'active',
      sources: [e.source],
      technologies: [],
      labels: [],
      param_count: 0,
      first_seen_at: new Date().toISOString(),
      last_seen_at: new Date().toISOString(),
      finding_count: FINDINGS.filter((f) => f.path === e.path).length,
      top_severity: 'medium',
    })),
    endpoint_total: eps.length,
    page: 1,
    per_page: 100,
    node_findings: fds.map((f, i) => ({
      id: `f-${i}`,
      title: f.title,
      severity: 'medium',
      status: 'new',
      path: f.path,
    })),
    node_finding_total: fds.length,
  }
}

describe('Paths tab: every node lists what it counts', () => {
  beforeEach(() => {
    state.level = level
  })
  afterEach(() => cleanup())

  it(
    'desktop: the pane lists the endpoints and the findings the node counts',
    { timeout: 60_000 },
    () => {
      state.phone = false
      for (const node of nodes()) {
        const { endpoints, findings } = counts(node)
        state.path = node
        render(
          <OriginPathsTab assetId="a1" assetName="https://blog.example.com" canCrawl={false} />
        )
        if (screen.queryByTestId('endpoint-pane')) {
          expect(endpoints, `${node}: a sole endpoint`).toBe(1)
          cleanup()
          continue
        }
        const pane = screen.getByTestId('path-node-pane')
        expect(pane.querySelectorAll('tbody tr').length, `${node}: endpoint rows`).toBe(endpoints)
        if (endpoints === 0) {
          expect(screen.getByTestId('path-node-uncrawled'), `${node}: note`).toBeInTheDocument()
        }
        const list = within(pane).queryByTestId('path-findings')
        expect(list?.querySelectorAll('li').length ?? 0, `${node}: finding rows`).toBe(findings)
        expect(screen.queryByText(/hide everything here|Nothing recorded/)).toBeNull()
        cleanup()
      }
    }
  )

  it(
    'phone: a node lists its own endpoints and findings, its folders hold the rest',
    { timeout: 60_000 },
    () => {
      state.phone = true
      for (const node of nodes()) {
        const { findings } = counts(node)
        if (findings === 0) continue
        state.path = node
        const here = level(node, true)
        render(
          <OriginPathsTab assetId="a1" assetName="https://blog.example.com" canCrawl={false} />
        )
        const rows =
          screen
            .queryByRole('list', { name: 'Paths at this level' })
            ?.querySelectorAll('li > button').length ?? 0
        expect(rows, `${node}: drill rows`).toBe(here.endpoints.length + here.folders.length)
        const list = screen.queryByTestId('path-findings')
        const listed = list?.querySelectorAll('li').length ?? 0
        expect(listed, `${node}: findings here`).toBe(here.node_findings?.length ?? 0)
        const below = here.folders.reduce((n, f) => n + f.findings, 0)
        expect(listed + below, `${node}: findings reachable`).toBe(findings)
        cleanup()
      }
    }
  )
})
