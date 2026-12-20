import type { Page, Route } from '@playwright/test'
import { test, expect } from '../fixtures/authenticated-page'

/**
 * The Web tab's path tree never shows a dead end: a node of the path tree that counts N
 * open findings lists them, as its endpoints or, when no endpoint is recorded
 * there (a path a scanner requested and no crawl listed), as the findings
 * list. Checked at 1280 px (tree and node pane) and 390 px (drill-down list),
 * for every node of a site shaped like the report that found the bug: plugin
 * folders with findings and no endpoints, a recorded scanner endpoint, and a
 * crawled page.
 *
 * The origin is created through the API; its levels are served by a route
 * mock that computes every level from one list of endpoints and findings the
 * way the server does (a node holds its own template and everything below
 * it; on a phone the node's own template only), so the check needs no scan.
 */

interface Ep {
  method: string
  path: string
  findings: number
  source: string
}
interface Fd {
  path: string
  title: string
}

const ENDPOINTS: Ep[] = [
  { method: 'GET', path: '/wp-login.php', findings: 1, source: 'crawl' },
  { method: 'ANY', path: '/wp-content/plugins/plugin-c/readme.txt', findings: 1, source: 'dast' },
]
// Findings at paths no endpoint records.
const UNRECORDED: Fd[] = [
  { path: '/wp-content/plugins/plugin-a/readme.txt', title: 'Outdated plugin A' },
  { path: '/wp-content/plugins/plugin-a/readme.txt', title: 'Plugin A disclosure' },
  { path: '/wp-content/plugins/plugin-b/readme.txt', title: 'Outdated plugin B' },
]
// Findings linked to the endpoints above (one each).
const LINKED: Fd[] = ENDPOINTS.map((e) => ({ path: e.path, title: `Finding at ${e.path}` }))

const under = (p: string, node: string) => node === '/' || p === node || p.startsWith(node + '/')

/** Every node of the model: each template and each folder above it. */
function nodes(): string[] {
  const out = new Set<string>(['/'])
  for (const p of [...ENDPOINTS.map((e) => e.path), ...UNRECORDED.map((f) => f.path)]) {
    const segs = p.split('/').filter(Boolean)
    for (let i = 1; i <= segs.length; i++) out.add('/' + segs.slice(0, i).join('/'))
  }
  return [...out]
}

/** What a node counts (its own template and everything below it). */
function counts(node: string) {
  const eps = ENDPOINTS.filter((e) => under(e.path, node))
  const fds = [...LINKED, ...UNRECORDED].filter((f) => under(f.path, node))
  return { endpoints: eps.length, findings: fds.length }
}

/** One endpoint as the API sends it; its id is its place in ENDPOINTS, so it is unique. */
function endpointRow(e: Ep, originAssetId = 'x') {
  const i = ENDPOINTS.indexOf(e)
  return {
    id: `00000000-0000-4000-8000-${String(i + 1).padStart(12, '0')}`,
    origin_asset_id: originAssetId,
    origin: 'https://paths.example.com',
    method: e.method,
    path_template: e.path,
    path_hash: 'h',
    kind: 'page',
    sources: [e.source],
    example_path: e.path,
    last_status: 200,
    auth_state: 'unknown',
    technologies: [],
    labels: [],
    state: 'active',
    in_scope: true,
    param_count: 0,
    first_seen_at: new Date(Date.now() - 9e8).toISOString(),
    last_seen_at: new Date(Date.now() - 3.6e6).toISOString(),
    finding_count: e.findings,
    top_severity: 'medium',
  }
}

function level(node: string, here: boolean) {
  const at = (p: string) => (here ? p === node : under(p, node))
  const child = (p: string) => {
    const rest = node === '/' ? p.slice(1) : p.slice(node.length + 1)
    return rest.split('/')[0]
  }
  const folders = new Map<string, { endpoints: number; findings: number; deeper: boolean }>()
  for (const p of nodes()) {
    if (p === '/' || p === node || !under(p, node)) continue
    const seg = child(p)
    const path = node === '/' ? `/${seg}` : `${node}/${seg}`
    if (folders.has(path)) continue
    const c = counts(path)
    folders.set(path, { ...c, deeper: nodes().some((q) => q.startsWith(path + '/')) })
  }
  const eps = ENDPOINTS.filter((e) => at(e.path))
  const fds = [...LINKED, ...UNRECORDED].filter((f) => at(f.path))
  const total = counts(node)
  return {
    path: node,
    totals: {
      recorded: ENDPOINTS.length,
      endpoints: total.endpoints,
      hidden: 0,
      out_of_scope: 0,
      findings: total.findings,
      unrecorded_findings: UNRECORDED.filter((f) => at(f.path)).length,
      top_severity: total.findings ? 'medium' : undefined,
      origin_findings: 0,
      capped: false,
    },
    folders: [...folders.entries()].map(([path, f]) => ({
      name: path.split('/').pop(),
      path,
      param: false,
      endpoints: f.endpoints,
      out_of_scope: 0,
      findings: f.findings,
      top_severity: f.findings ? 'medium' : undefined,
      has_folders: f.deeper,
    })),
    folders_truncated: false,
    endpoints: eps.map((e) => endpointRow(e)),
    endpoint_total: eps.length,
    page: 1,
    per_page: 100,
    node_findings: fds.map((f, i) => ({
      id: `00000000-0000-4000-9000-${String(i + 1).padStart(12, '0')}`,
      title: f.title,
      severity: 'medium',
      status: 'new',
      path: f.path,
    })),
    node_finding_total: fds.length,
  }
}

async function originWithMockedPaths(page: Page): Promise<string> {
  await page.goto('/assets', { timeout: 60_000 })
  const created = await page.evaluate(async () => {
    const csrf = document.cookie.match(/(?:^|; )csrf_token=([^;]+)/)?.[1] ?? ''
    const res = await fetch('/api/v1/assets', {
      method: 'POST',
      credentials: 'same-origin',
      headers: { 'Content-Type': 'application/json', 'X-CSRF-Token': decodeURIComponent(csrf) },
      body: JSON.stringify({
        name: `https://paths-${Date.now()}-${Math.random().toString(36).slice(2, 8)}.example.com`,
        type: 'service',
        sub_type: 'http',
        criticality: 'medium',
      }),
    })
    return { status: res.status, body: await res.json().catch(() => null) }
  })
  const id = (created.body as { id?: string } | null)?.id
  test.skip(!id, `could not create a web origin: ${created.status}`)
  await page.route('**/api/v1/assets/*/web-paths**', (r: Route) => {
    const q = new URL(r.request().url()).searchParams
    return r.fulfill({ json: level(q.get('path') ?? '/', q.get('here') === 'true') })
  })
  // The endpoint a sole-endpoint leaf shows (its parameters: none).
  await page.route('**/api/v1/web-endpoints/**', (r: Route) => {
    const url = new URL(r.request().url())
    if (url.pathname.endsWith('/parameters')) return r.fulfill({ json: { data: [] } })
    const epId = url.pathname.split('/').pop()
    const e = ENDPOINTS.find((x) => endpointRow(x).id === epId)
    return e ? r.fulfill({ json: endpointRow(e, id) }) : r.fallback()
  })
  return id!
}

/** Opens a node; true when the pane shows the node, false when it shows its one endpoint. */
async function open(page: Page, id: string, node: string): Promise<boolean> {
  await page.goto(`/assets/${id}?tab=web&path=${encodeURIComponent(node)}`, { timeout: 60_000 })
  const address = page.getByTestId('path-node-address')
  const endpoint = page.getByTestId('endpoint-detail')
  await expect(address.or(endpoint).first()).toBeVisible()
  if (await endpoint.isVisible()) return false
  await expect(address).toContainText(node)
  return true
}

test.describe(
  'Web tab paths: every node lists what it counts',
  { tag: ['@attack-surface'] },
  () => {
    test('1280 px: the node pane lists the endpoints or the findings it counts', async ({
      page,
    }) => {
      test.setTimeout(180_000)
      await page.setViewportSize({ width: 1280, height: 900 })
      const id = await originWithMockedPaths(page)
      for (const node of nodes()) {
        const { endpoints, findings } = counts(node)
        if (findings === 0 && endpoints === 0) continue
        if (!(await open(page, id, node))) {
          // A leaf with one endpoint shows that endpoint and the findings at its path.
          expect(endpoints, `${node}: a sole endpoint`).toBe(1)
          await expect(
            page.getByTestId('endpoint-detail').getByTestId('path-findings').locator('li'),
            `${node}: finding rows`
          ).toHaveCount(findings)
          continue
        }
        const pane = page.getByTestId('path-node-pane')
        await expect(pane, `${node}: no pane`).toBeVisible()
        if (endpoints > 0) {
          await expect(pane.locator('tbody tr'), `${node}: endpoint rows`).toHaveCount(endpoints)
        } else {
          await expect(page.getByTestId('path-node-uncrawled'), `${node}: no note`).toBeVisible()
        }
        await expect(
          pane.getByTestId('path-findings').locator('li'),
          `${node}: finding rows`
        ).toHaveCount(findings)
      }
    })

    test('390 px: every node with findings leads to them', async ({ page }) => {
      test.setTimeout(180_000)
      await page.setViewportSize({ width: 390, height: 844 })
      const id = await originWithMockedPaths(page)
      for (const node of nodes()) {
        const { findings } = counts(node)
        if (findings === 0) continue
        await open(page, id, node)
        const here = level(node, true)
        const pane = page.getByTestId('path-node-pane')
        await expect(pane, `${node}: no pane`).toBeVisible()
        // On a phone a level lists its own endpoints and its sub-folders, and
        // the findings at its own path: together they hold all N.
        const drill = page.getByRole('list', { name: 'Paths at this level' }).locator('li > button')
        await expect(drill, `${node}: drill rows`).toHaveCount(
          here.endpoints.length + here.folders.length
        )
        const listed = here.node_findings.length
        const below = here.folders.reduce((n, f) => n + f.findings, 0)
        expect(listed + below, `${node}: findings reachable`).toBe(findings)
        if (listed > 0) {
          await expect(pane.getByTestId('path-findings').locator('li')).toHaveCount(listed)
        }
      }
    })
  }
)
