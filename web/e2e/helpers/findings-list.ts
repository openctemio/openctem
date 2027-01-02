import type { Page } from '@playwright/test'

/**
 * How many of the listed findings are informational: a one-row read that only
 * counts, for the "of which N informational" label beside the total.
 */
export function isInformationalCount(url: string | URL): boolean {
  const p = new URL(url).searchParams
  return p.get('informational') === 'true' && p.get('per_page') === '1'
}

/**
 * The findings page's list request, not the ones beside it that only count:
 * what the list leaves out (`out_of_scope=only`), the informational share and
 * the practices. A count can answer before the list, with no rows, so a test
 * that waits for the rows names the list.
 */
export function isFindingsList(url: string | URL): boolean {
  const u = new URL(url)
  if (u.searchParams.get('include') === 'practice_counts') return false
  if (isInformationalCount(u)) return false
  return u.pathname === '/api/v1/findings' && u.searchParams.get('out_of_scope') !== 'only'
}

/**
 * Opens the findings page and gives the number of findings in its list, once
 * they are drawn. A quiet network does not say that: it can be quiet before
 * the page has drawn anything, and a test that then looks for a row and skips
 * without one skips although the stack has findings.
 */
export async function openFindingsList(page: Page, path = '/findings'): Promise<number> {
  const answer = page.waitForResponse((r) => isFindingsList(r.url()) && r.ok(), {
    timeout: 60_000,
  })
  await page.goto(path)
  const { data } = (await (await answer).json()) as { data?: unknown[] }
  const count = data?.length ?? 0
  if (count > 0) {
    await page
      .locator('[data-slot="finding-title-cell"]')
      .filter({ visible: true })
      .first()
      .waitFor({ timeout: 20_000 })
  }
  await page.waitForLoadState('networkidle')
  return count
}
