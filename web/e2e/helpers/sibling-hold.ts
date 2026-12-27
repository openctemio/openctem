import type { Page, Route as PlaywrightRoute } from '@playwright/test'

/**
 * Measures what sibling pages share while a person switches between them: the
 * page title, the main button (its end edge), every tab, the view switch and
 * the search row. The boxes are read in every animation frame from the click
 * on, so the first frame that shows the next page counts as much as the
 * settled one. Shifts right after a click are not left out (the browser's own
 * layout-shift score skips them).
 */

export interface Sibling {
  /** The page's address. */
  path: string
  /**
   * How to get there from a sibling: its route tab (default), an in-page tab
   * by its place in the row, or a button of the view switch by its place.
   */
  via?: { tab: number } | { view: number }
}

export interface Point {
  x: number
  y: number
}
export type Boxes = Record<string, Point>

export interface Shot {
  /** The page the frame shows: its path and its `tab` or `view`. */
  at: string
  boxes: Boxes
  /** Height and place of the lead row, when the page draws one. */
  lead: { y: number; h: number; lines: number } | null
}

/** Reads the shared parts of the page as drawn now. Runs in the browser. */
function readShot(): Shot {
  const main = document.querySelector('main') ?? document.body
  const shown = (el: Element | null | undefined): el is HTMLElement => {
    if (!el) return false
    const r = el.getBoundingClientRect()
    return r.width > 1 && r.height > 1 && getComputedStyle(el).visibility !== 'hidden'
  }
  const boxes: Record<string, { x: number; y: number }> = {}
  const put = (name: string, el: Element | null | undefined, edge: 'start' | 'end' = 'start') => {
    if (!shown(el)) return
    const r = el.getBoundingClientRect()
    const px = (n: number) => Math.round(n * 10) / 10
    boxes[name] = { x: px(edge === 'end' ? r.right : r.left), y: px(r.top) }
  }
  put('title', main.querySelector('h1'))
  const actions = Array.from(
    main.querySelectorAll('[data-slot="page-header-actions"] :is(button, a[href])')
  ).filter(shown)
  put('main button', actions[actions.length - 1], 'end')
  const strip = main.querySelector('nav[data-slot="page-tabs"], [role="tablist"]')
  const tabs = Array.from(strip?.querySelectorAll(':scope > a, [role="tab"]') ?? []).filter(shown)
  tabs.forEach((tab, i) => put(`tab ${i + 1}`, tab))
  put('view switch', main.querySelector('[data-slot="view-switcher"]'), 'end')
  // The page's own search row, not one inside a pane or a card of the page.
  const search = Array.from(main.querySelectorAll('[data-slot="list-toolbar"]')).find(
    (el) =>
      shown(el) &&
      el.querySelector('input') &&
      !el.closest('[data-slot="decision-queue-detail"], [data-slot="card"], [role="dialog"]')
  )
  put('search row', search)
  const leadEl = main.querySelector('[data-slot="page-lead"]')
  const lead = shown(leadEl) ? leadEl.getBoundingClientRect() : null
  const q = new URLSearchParams(location.search)
  const active = strip?.querySelector('[aria-current="page"], [role="tab"][data-state="active"]')
  return {
    // The tab drawn as open, not the address: the address may change first.
    at: `${tabs.indexOf(active as HTMLElement)}|${q.get('view') ?? ''}`,
    boxes,
    lead: lead
      ? { y: Math.round(lead.top), h: Math.round(lead.height), lines: lead.height > 40 ? 2 : 1 }
      : null,
  }
}

export async function shot(page: Page): Promise<Shot> {
  return page.evaluate(readShot)
}

/**
 * Counts the API reads on their way, so "settled" means every answer is drawn.
 * The read behind the late notice is held on purpose and is not waited for.
 */
export function trackReads(page: Page) {
  const open = new Set<unknown>()
  let last = Date.now()
  const isRead = (url: string) =>
    /\/api\/v1\//.test(url) && !/\/(ws|threat-intel\/freshness)(\?|$)/.test(url)
  page.on('request', (r) => {
    if (isRead(r.url())) {
      open.add(r)
      last = Date.now()
    }
  })
  const done = (r: unknown) => {
    if (open.delete(r)) last = Date.now()
  }
  page.on('requestfinished', done)
  page.on('requestfailed', done)
  return {
    /** Waits until no read is open for 300 ms (at most `max` ms). */
    async settled(max = 15_000) {
      const end = Date.now() + max
      while (Date.now() < end) {
        if (open.size === 0 && Date.now() - last > 300) break
        await page.waitForTimeout(50)
      }
      await page.evaluate(
        () => new Promise((r) => requestAnimationFrame(() => requestAnimationFrame(r)))
      )
    },
  }
}

/** Brings a sibling's control into full view the way a swipe does, then lets the row rest. */
async function bringIntoView(page: Page, selector: string, index: number) {
  await page.evaluate(
    ([sel, i]) => {
      const el = document.querySelectorAll<HTMLElement>(sel as string)[i as number]
      const row = el?.closest<HTMLElement>('nav, [role="tablist"]')
      if (!el || !row || row.scrollWidth <= row.clientWidth) return
      row.dispatchEvent(new Event('touchstart'))
      const a = el.getBoundingClientRect()
      const s = row.getBoundingClientRect()
      row.scrollLeft += a.left - s.left - (s.width - a.width) / 2
    },
    [selector, index] as const
  )
  await page.waitForTimeout(80)
}

const ROUTE_TABS = 'main nav[data-slot="page-tabs"] > a'
const PAGE_TABS = 'main [role="tablist"] [role="tab"]'
const VIEWS = 'main [data-slot="view-switcher"] button'

/** The boxes before the switch, and every different frame of the next page after it. */
export async function switchTo(
  page: Page,
  to: Sibling,
  settle: () => Promise<void>
): Promise<{ before: Shot; frames: Shot[]; after: Shot }> {
  const [selector, index] = await (async (): Promise<[string, number]> => {
    if (to.via && 'tab' in to.via) return [PAGE_TABS, to.via.tab]
    if (to.via && 'view' in to.via) return [VIEWS, to.via.view]
    const hrefs = await page
      .locator(ROUTE_TABS)
      .evaluateAll((els) => els.map((el) => el.getAttribute('href')))
    const at = hrefs.indexOf(to.path)
    if (at < 0) throw new Error(`no tab opens ${to.path}; the row has ${hrefs.join(', ')}`)
    return [ROUTE_TABS, at]
  })()
  await bringIntoView(page, selector, index)
  const before = await shot(page)
  // As text, so the reader outlives this call (the page's content policy lets
  // no script build a function from a string itself).
  await page.evaluate(`window.__readShot = ${readShot.toString()}`)
  await page.evaluate(
    ({ selector, index }) => {
      const w = window as unknown as {
        __hold: { frames: string[]; stop: boolean }
        __readShot: () => unknown
      }
      const take = w.__readShot
      w.__hold = { frames: [], stop: false }
      const first = JSON.stringify(take())
      const tick = () => {
        if (w.__hold.stop) return
        const now = JSON.stringify(take())
        const seen = w.__hold.frames
        if (now !== first && now !== seen[seen.length - 1]) seen.push(now)
        requestAnimationFrame(tick)
      }
      const el = document.querySelectorAll<HTMLElement>(selector)[index]
      // In-page tabs answer to the pointer going down, links and buttons to the click.
      if (el.getAttribute('role') === 'tab')
        el.dispatchEvent(new MouseEvent('mousedown', { bubbles: true, button: 0 }))
      else el.click()
      requestAnimationFrame(tick)
    },
    { selector, index }
  )
  await page.waitForFunction((path) => location.pathname + location.search === path, to.path, {
    timeout: 30_000,
  })
  await settle()
  const after = await shot(page)
  const frames = await page.evaluate(() => {
    const w = window as unknown as { __hold: { frames: string[]; stop: boolean } }
    w.__hold.stop = true
    return w.__hold.frames
  })
  return {
    before,
    frames: frames.map((f) => JSON.parse(f) as Shot).filter((f) => f.at === after.at),
    after,
  }
}

/** What moved between two readings, for the parts both of them draw (px). */
export function moved(a: Boxes, b: Boxes): Record<string, number> {
  const out: Record<string, number> = {}
  for (const name of Object.keys(a)) {
    if (!b[name]) continue
    const d = Math.max(Math.abs(a[name].x - b[name].x), Math.abs(a[name].y - b[name].y))
    // Sub-pixel text rounding is not a movement a person can see.
    if (d >= 0.5) out[name] = Math.round(d)
  }
  return out
}

/** Reads that say who is signed in and what the shell shows: never held, emptied or failed. */
export const SHELL =
  /\/api\/v1\/(me|auth|users\/me|tenants|notifications|permissions|modules|asset-types|threat-intel\/freshness|platform|ws|config|branding|settings\/risk)/

export type Answers = 'full' | 'held' | 'empty' | 'failed'

/** An answer of the same shape with nothing in it. */
function emptied(value: unknown): unknown {
  if (Array.isArray(value)) return []
  if (typeof value === 'number') return 0
  if (value && typeof value === 'object')
    return Object.fromEntries(Object.entries(value).map(([k, v]) => [k, emptied(v)]))
  return value
}

/** Makes the page's own reads answer as asked. `release` lets held answers through. */
export async function answerAs(page: Page, answers: Answers) {
  let release = () => {}
  const held = new Promise<void>((resolve) => (release = resolve))
  if (answers !== 'full') {
    await page.route(/\/api\/v1\//, async (route: PlaywrightRoute) => {
      const url = new URL(route.request().url())
      // The shell's own reads go on to the handlers set before this one (the late notice).
      if (route.request().method() !== 'GET' || SHELL.test(url.pathname)) return route.fallback()
      if (answers === 'held') {
        await held
        return route.continue().catch(() => {})
      }
      if (answers === 'failed')
        return route.fulfill({ status: 500, json: { code: 'INTERNAL', message: 'failed' } })
      const response = await route.fetch().catch(() => null)
      if (!response) return route.abort().catch(() => {})
      const body = await response.json().catch(() => null)
      return route.fulfill({ response, json: emptied(body) }).catch(() => {})
    })
  }
  return { release }
}
