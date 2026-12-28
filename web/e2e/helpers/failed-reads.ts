import fs from 'fs'
import path from 'path'
import type { Page, Request } from '@playwright/test'
import { test, expect } from '../fixtures/authenticated-page'
import { staticRoutes } from './routes'

/**
 * What a page says while every read of its data answers 500
 * (server/docs/specs/read-error-is-not-empty.md).
 */

/** What the shell needs to draw a page at all: who is here, and what they may do. */
const SHELL =
  /^\/api\/v1\/(me\/(bootstrap|permissions|modules|tenants|preferences)|me$|users\/me$|auth\/|version|admin\/web-version|platform\/config)/

/** The API reads on their way, and when the last one ended. */
const reads = new WeakMap<Page, { open: number; seen: boolean; last: number }>()

/** Every read of the page's data fails from here on. Call it before the page is opened. */
async function failReads(page: Page) {
  // The page's timers can then be moved on: a failed read is tried again
  // after seconds that nobody needs to wait for.
  await page.clock.install()
  const state = { open: 0, seen: false, last: Date.now() }
  reads.set(page, state)
  const isRead = (request: Request) => new URL(request.url()).pathname.startsWith('/api/')
  const ended = (request: Request) => {
    if (!isRead(request)) return
    state.open--
    state.last = Date.now()
  }
  page.on('request', (request) => {
    if (!isRead(request)) return
    state.open++
    state.seen = true
  })
  page.on('requestfinished', ended)
  page.on('requestfailed', ended)
  await page.route('**/api/v1/**', (route) => {
    const request = route.request()
    if (request.method() !== 'GET' || SHELL.test(new URL(request.url()).pathname))
      return route.fallback()
    return route.fulfill({
      status: 500,
      contentType: 'application/json',
      body: '{"code":"INTERNAL_ERROR","message":"Internal server error"}',
    })
  })
}

const LOADING = 'main [data-slot="skeleton"], main [aria-busy="true"]'

/** No read on its way, something drawn and nothing of it loading; gives up after `patience` (some pages poll). */
async function settled(page: Page, patience = 5_000) {
  const state = reads.get(page)!
  const quiet = () => state.seen && state.open <= 0 && Date.now() - state.last > 150
  for (const until = Date.now() + patience; Date.now() < until;) {
    if (
      quiet() &&
      (await page.locator('main').first().innerText()).trim() &&
      !(await page.locator(LOADING).filter({ visible: true }).count())
    )
      return
    await page.waitForTimeout(50)
  }
}

/** Looks after the first answer and again after the next try: a page draws its loading state in between. */
async function claimed(page: Page): Promise<string[]> {
  const out = new Set<string>()
  for (let look = 0; look < 2; look++) {
    if (look) {
      // Until all its files are there, a page takes the jump for a lost file and reloads.
      await page.locator('html[data-page-started]').waitFor({ state: 'attached' })
      await page.clock.fastForward(30_000)
    }
    await settled(page, look ? 1_500 : undefined)
    for (const c of await claims(page)) out.add(c)
  }
  return [...out]
}

/**
 * The claims on screen that only an answer could back: an empty state (with or
 * without a tick), and a count of 0.
 */
function claims(page: Page): Promise<string[]> {
  return page.evaluate(() => {
    const seen = (e: Element) =>
      e.checkVisibility({ visibilityProperty: true, opacityProperty: true }) &&
      e.getBoundingClientRect().width > 1
    const text = (e: Element) => (e.textContent ?? '').replace(/\s+/g, ' ').trim().slice(0, 100)
    const main = document.querySelector('main')
    if (!main) return ['no page content']
    const none = '[data-slot="empty-state"], [data-testid$="first-run"]'
    const out = [...main.querySelectorAll(none)].filter(seen).map((e) => `empty state "${text(e)}"`)
    const nodes = document.createTreeWalker(main, NodeFilter.SHOW_TEXT)
    for (let n = nodes.nextNode(); n; n = nodes.nextNode()) {
      const said = (n.textContent ?? '').trim()
      const at = n.parentElement
      if (at && /^0( ?%|\.0+(?![.\d]).*| \D.*)?$/.test(said) && seen(at))
        out.push(`"${said}" in "${text(at.parentElement?.parentElement ?? at)}"`)
    }
    return [...new Set(out)]
  })
}

/** Opens a page, then each of its tabs, and gives what they claim. */
async function claimsOnEveryTab(page: Page, path: string): Promise<string[]> {
  await page.goto(path)
  await page.locator('main').first().waitFor({ timeout: 45_000 })
  await settled(page)
  const at = new URL(page.url()).pathname
  // It only forwards: checked under the page it lands on.
  if (at !== path.split('?')[0]) return []
  const out = (await claimed(page)).map((c) => `${path}: ${c}`)
  const tabs = page.locator('main [role="tab"]:visible')
  for (let i = 0; i < (await tabs.count()); i++) {
    const tab = tabs.nth(i)
    if ((await tab.getAttribute('aria-selected')) === 'true') continue
    // A tab that is a page of its own has its own test.
    const href = await tab.getAttribute('href')
    if (href && new URL(href, page.url()).pathname !== at) continue
    const name = (await tab.innerText()).replace(/\s+/g, ' ')
    await tab.click()
    out.push(...(await claimed(page)).map((c) => `${path}, tab ${name}: ${c}`))
  }
  return [...new Set(out)]
}

/** Views of a page that are not tabs. */
const VIEWS = [
  '/scope?view=out',
  '/scope?view=undecided',
  '/scope?view=pending',
  '/attack-surface/exposures?view=assets',
  '/credentials?view=identities',
  '/findings/approvals?view=groups',
]

/** What a page may still say, with the reason. */
const SAID_WITHOUT_A_READ: Record<string, RegExp> = {
  // Not about data: who may create organizations here, and "type a host".
  '/settings/tenant/create': /Organizations are created by/,
  '/scans/lookup': /Did this traffic come from our scans/,
  // It does say that the read failed, in the empty state's block.
  '/attack-surface/posture': /Could not load the posture/,
  // This visit's own decisions, counted in the browser. The queue's own count
  // still says 0 here.
  '/findings/triage': /"0 (to undo|decided|in the queue)/,
  // How many fields of the form are filled in.
  '/pentest/findings/new': /Ready to submit/,
}

/**
 * Registers the share of the pages that belongs to one spec file. Every
 * `read-error-is-not-empty-*.spec.ts` takes an equal share, so the shard
 * planner can place them apart; one file more or less only moves pages.
 */
export function failedReadChecks(file: string, options: { tag: string[] }) {
  const files = fs
    .readdirSync(path.dirname(file))
    .filter((f) => /^read-error-is-not-empty-[a-z]\.spec\.ts$/.test(f))
    .sort()
  const own = files.indexOf(path.basename(file))
  if (own < 0) throw new Error(`${file} is not one of the read-error specs`)
  const routes = [...staticRoutes(), ...VIEWS].filter((_, i) => i % files.length === own)
  for (const route of routes)
    test(`failed reads are not told as empty on ${route}`, options, async ({ page }) => {
      test.setTimeout(180_000)
      await page.setViewportSize({ width: 1440, height: 1000 })
      await failReads(page)
      const allowed = SAID_WITHOUT_A_READ[route]
      const claimed = await claimsOnEveryTab(page, route)
      expect(claimed.filter((c) => !allowed?.test(c))).toEqual([])
    })
}
