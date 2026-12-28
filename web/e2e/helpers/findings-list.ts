import type { Page } from '@playwright/test'

/**
 * The findings page's list request, not the two beside it that only count:
 * what the list leaves out (`out_of_scope=only`) and the practices. The first
 * can answer before the list, with no rows, so a test that waits for the rows
 * names the list.
 */
export function isFindingsList(url: string | URL): boolean {
  const u = new URL(url)
  if (u.searchParams.get('include') === 'practice_counts') return false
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
