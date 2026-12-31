import { randomUUID } from 'node:crypto'
import type { Page } from '@playwright/test'
import { SHELL } from './sibling-hold'

/**
 * News that arrives while a person is on a page: a list with a new record on
 * top and larger totals. `arrive` changes the answers from then on and makes
 * the page read them again.
 */

/** A count has room for two digits; a third one widens it by up to 8px. */
const GROWTH = 37
const NEW_NAME = 'Arrived a moment ago'

function grown(value: unknown, key = ''): unknown {
  if (typeof value === 'number')
    return /^(total|count)$|_(total|count)$/.test(key) ? value + GROWTH : value
  if (Array.isArray(value)) return value.map((v) => grown(v))
  if (value && typeof value === 'object')
    return Object.fromEntries(
      Object.entries(value).map(([k, v]) => [k, k === 'total_pages' ? v : grown(v, k)])
    )
  return value
}

/** The first record again as a new one, with a name of its own. */
function newRecord(first: Record<string, unknown>): Record<string, unknown> {
  const out: Record<string, unknown> = { ...first, id: randomUUID() }
  for (const key of ['name', 'title', 'display_name', 'message', 'asset_name', 'scan_name', 'host'])
    if (typeof out[key] === 'string') out[key] = NEW_NAME
  return out
}

/** Larger numbers, and a new record on top of every list of the answer. */
function withNews(body: unknown): unknown {
  const next = grown(body)
  const add = (list: unknown) =>
    Array.isArray(list) && list[0] && typeof list[0] === 'object' && 'id' in list[0]
      ? [newRecord(list[0] as Record<string, unknown>), ...list]
      : list
  if (!next || typeof next !== 'object' || Array.isArray(next)) return add(next)
  return Object.fromEntries(Object.entries(next).map(([k, v]) => [k, add(v)]))
}

export async function newsFor(page: Page) {
  let on = false
  let sent = 0
  await page.route(/\/api\/v1\//, async (route) => {
    const url = new URL(route.request().url())
    const own = !SHELL.test(url.pathname) || /\/notifications$/.test(url.pathname)
    if (!on || route.request().method() !== 'GET' || !own) return route.fallback()
    const response = await route.fetch().catch(() => null)
    if (!response) return route.abort().catch(() => {})
    const body = await response.json().catch(() => null)
    sent++
    return route.fulfill({ response, json: withNews(body) }).catch(() => {})
  })
  return {
    async arrive(shows: () => Promise<boolean>) {
      on = true
      return readAgain(page, shows)
    },
    /** How many answers with news the page has read. */
    sent: () => sent,
  }
}

/** The longest time a list keeps an answer before it asks again (teams). */
const KEPT_MS = 30_000

/**
 * The page reads its answers again the way it does for a person: because the
 * connection comes back or, where a list does not follow that, with the
 * page's own Refresh button. A list does not ask again while its answer is
 * young, so both are tried until the news is on screen. Returns whether it
 * is: a page that never asks again returns false.
 */
async function readAgain(page: Page, shows: () => Promise<boolean>): Promise<boolean> {
  const refresh = page.locator('main').getByRole('button', { name: 'Refresh', exact: true })
  const end = Date.now() + KEPT_MS + 5_000
  for (let turn = 0; Date.now() < end; turn++) {
    // Answers younger than 2 s are not read again.
    await page.waitForTimeout(2100)
    await page.evaluate(() => window.dispatchEvent(new Event('online')))
    if (turn > 0 && (await refresh.first().isVisible())) await refresh.first().click()
    for (let waited = 0; waited < 1000; waited += 200) {
      if (await shows()) return true
      await page.waitForTimeout(200)
    }
  }
  return false
}
