import { test, expect } from '../fixtures/authenticated-page'
import { isFindingsList, isInformationalCount } from '../helpers/findings-list'

/**
 * Query mode of the findings search field sends nothing to the server while
 * the person types: no parse, no list fetch, no count, no value lookup for a
 * one-character value. Enter applies: one check of the text and one list
 * fetch. Needs no particular data.
 */

const WATCHED = /\/api\/v1\/(query\/(parse|values)|findings(\?|$))/

/** "GET /api/v1/findings"; the requests beside the list that only count have their own names. */
function named(method: string, url: string): string {
  const { pathname, searchParams } = new URL(url)
  if (searchParams.get('include') === 'practice_counts') return `${method} ${pathname} (practices)`
  if (isInformationalCount(url)) return `${method} ${pathname} (informational)`
  const count = pathname === '/api/v1/findings' && !isFindingsList(url)
  return `${method} ${pathname}${count ? ' (left out)' : ''}`
}

test.describe('Query mode applies on request only', { tag: ['@findings'] }, () => {
  test('typing 20 characters sends nothing; Enter sends one check and one list fetch', async ({
    page,
  }) => {
    await page.setViewportSize({ width: 1440, height: 900 })
    await page.goto('/findings')
    await page.getByRole('button', { name: /^query$/i }).click()
    const box = page.getByRole('combobox', { name: /filter as query text/i })
    await expect(box).toBeEnabled({ timeout: 20_000 })
    await page.waitForLoadState('networkidle')

    const seen: string[] = []
    page.on('request', (r) => {
      if (WATCHED.test(r.url())) seen.push(named(r.method(), r.url()))
    })
    await box.fill('')
    const text = 'severity>=high kev=t'
    expect(text).toHaveLength(20)
    await box.pressSequentially(text, { delay: 60 })
    await page.waitForTimeout(1500)
    expect(seen).toEqual([])
    // The edit is marked and announced, and the run control is enabled.
    await expect(page.getByText(/not applied yet/i)).toBeAttached()
    // A field the schema knows completes locally: no value lookup.
    await box.fill('severity>=high is_in_kev=true')
    await page.waitForTimeout(800)
    expect(seen).toEqual([])

    await box.press('Enter')
    await expect(page).toHaveURL(/is_in_kev=true/)
    await page.waitForLoadState('networkidle')
    const parses = seen.filter((s) => s.endsWith('/query/parse'))
    const lists = seen.filter((s) => s.startsWith('GET') && s.endsWith('/findings'))
    // One check on Enter; the page prints the new filter back once.
    expect(parses.length).toBeGreaterThanOrEqual(1)
    expect(parses.length).toBeLessThanOrEqual(2)
    expect(lists).toHaveLength(1)
    expect(seen.filter((s) => s.endsWith('(left out)')).length).toBeLessThanOrEqual(1)
    expect(seen.filter((s) => s.endsWith('(practices)')).length).toBeLessThanOrEqual(1)
    // A new filter has its own informational share, counted once.
    expect(seen.filter((s) => s.endsWith('(informational)')).length).toBeLessThanOrEqual(1)
    expect(seen.filter((s) => s.includes('/query/values'))).toEqual([])
    console.log(`requests after Enter: ${JSON.stringify(seen)}`)
  })

  test('Basic mode: typed search waits for pauses and never parses', async ({ page }) => {
    await page.setViewportSize({ width: 1440, height: 900 })
    await page.goto('/findings')
    const search = page.getByRole('searchbox', { name: /search findings/i })
    await expect(search).toBeVisible({ timeout: 20_000 })
    await page.waitForLoadState('networkidle')
    const seen: string[] = []
    page.on('request', (r) => {
      if (WATCHED.test(r.url())) seen.push(named(r.method(), r.url()))
    })
    await search.pressSequentially('remote code', { delay: 60 })
    await page.waitForTimeout(1500)
    console.log(`basic-mode requests for 11 keys: ${JSON.stringify(seen)}`)
    // useSearchQuery: 300 ms after a pause, 2 characters at least (one fetch per word typed at
    // a steady pace, not one per key).
    expect(seen.filter((s) => s.endsWith('/findings')).length).toBeLessThanOrEqual(2)
    expect(seen.filter((s) => s.includes('/query/'))).toEqual([])
  })
})
