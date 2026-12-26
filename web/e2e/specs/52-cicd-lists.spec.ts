import type { Request } from '@playwright/test'
import { test, expect } from '../fixtures/authenticated-page'
import { layoutDefects, seriousAxe } from '../helpers/layout'

/**
 * CI/CD lists: Pipelines (/ci-cd) and Runs (/ci-cd?view=runs) at 1440 px and
 * 390 px. No sideways scroll (the runs list is the shared table, so a phone
 * gets cards, not a clipped table), no serious axe violation, and each tab
 * loads within its request budget with no request sent twice:
 *   Pipelines, 3: /me/bootstrap, the pipeline page (/ci/pipelines) and the
 *     refused jobs (/ci/trust-refusals, the notice above the list, CI writers
 *     only; it carries the tokens refused before they verified as well);
 *   Pipelines with a refused job and its notice, 3: the same three;
 *   Runs, 2: /me/bootstrap and the run page.
 * The seed has no CI data: the empty states are what is measured. The refused
 * job is an answer this spec writes itself.
 */

const PAGES: Array<{ path: string; budget: number; refused?: boolean }> = [
  { path: '/ci-cd', budget: 3 },
  { path: '/ci-cd', budget: 3, refused: true },
  { path: '/ci-cd?view=runs', budget: 2 },
]

/** GET /ci/trust-refusals with 120 jobs refused for their audience until an hour ago. */
function refusedJobs() {
  const ago = (h: number) => new Date(Date.now() - h * 3_600_000).toISOString()
  const issuer = 'https://gitlab.example.com'
  return {
    data: [],
    unverified: {
      data: [
        {
          issuer,
          reason: 'not_verified',
          cause: 'audience',
          signed: true,
          first_seen: ago(50),
          last_seen: ago(1),
          count: 120,
        },
      ],
      configured_issuers: [
        { config_id: 'c1', name: 'GitLab acme', provider: 'gitlab', issuer, enabled: true },
      ],
    },
  }
}

function isApi(req: Request): boolean {
  const type = req.resourceType()
  return (type === 'fetch' || type === 'xhr') && new URL(req.url()).pathname.startsWith('/api/v1/')
}

test.describe('CI/CD lists', { tag: ['@sensors'] }, () => {
  for (const width of [1440, 390]) {
    for (const { path, budget, refused } of PAGES) {
      test(`${path}${refused ? ' with a refused job' : ''} at ${width}px`, async ({ page }) => {
        await page.setViewportSize({ width, height: 900 })
        const seen: string[] = []
        page.on('request', (r) => {
          // The shell's own out-of-date-data read is not the page's (request-budget.json).
          if (isApi(r) && new URL(r.url()).pathname !== '/api/v1/threat-intel/freshness') {
            const u = new URL(r.url())
            seen.push(`${r.method()} ${u.pathname}${u.search}`)
          }
        })
        if (refused)
          await page.route('**/api/v1/ci/trust-refusals?*', (route) =>
            route.fulfill({ json: refusedJobs() })
          )
        await page.goto(path)
        await expect(
          page.locator('main#content').getByRole('heading', { level: 1, name: 'CI/CD integration' })
        ).toBeVisible({ timeout: 30_000 })
        if (refused) await expect(page.getByTestId('ci-refusal-notice')).toContainText('120 jobs')
        await page.waitForLoadState('networkidle')
        expect(await layoutDefects(page)).toEqual([])
        expect(await seriousAxe(page)).toEqual([])
        expect(seen.length, seen.join('\n')).toBeLessThanOrEqual(budget)
        expect(new Set(seen).size, seen.join('\n')).toBe(seen.length)
      })
    }
  }
})
