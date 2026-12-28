import { test, expect } from '../fixtures/authenticated-page'
import {
  answerAs,
  moved,
  shot,
  switchTo,
  trackReads,
  type Answers,
  type Shot,
  type Sibling,
} from './sibling-hold'

/**
 * Pages hold still when a person switches between siblings (docs/ui-style-contract.md,
 * "Pages hold still"): the title, the main button, the tabs,
 * the view switch and the search row keep their exact place, 0 px, from the
 * first frame of the next page until every answer is drawn, whether the
 * answers are there, late, empty or failed, and when a notice comes late.
 *
 * Each family is walked once forward and once back, so every page is entered
 * from both neighbours. Every reading is compared with the page before it and
 * with the first page of the walk; so any two pages of a family agree, not
 * only neighbours.
 * Each test attaches its movement as JSON.
 *
 * One spec file per family (`specs/sibling-holds-still-*.spec.ts`): a file is
 * the smallest part a CI shard can take, and all families together fill more
 * than one.
 */

interface Family {
  name: string
  /** The section's area tag and `@phone`. */
  tag: string[]
  pages: readonly Sibling[]
  /** Every page of the family has a lead row. */
  lead?: boolean
}

const WIDTHS = [1440, 1024, 390] as const
const STATES: readonly Answers[] = ['full', 'held', 'empty', 'failed']
const LATE_NOTICE = {
  stale: true,
  reasons: ['data_stale'],
  sources: ['kev'],
  stale_since: new Date(Date.now() - 13 * 3600 * 1000).toISOString(),
}

/** A reading without the tabs. */
const exceptTabs = (s: Shot): Shot => ({
  ...s,
  boxes: Object.fromEntries(Object.entries(s.boxes).filter(([name]) => !name.startsWith('tab '))),
})

/** There and back: every page is entered from both of its neighbours. */
const walk = (pages: readonly Sibling[]) => [...pages.slice(1), ...pages.slice(0, -1).reverse()]

/** The way into a page; the list view of Assets is also a button of the view switch. */
const wayInto = (to: Sibling, from: string): Sibling =>
  to.path === '/assets' && from === '/assets?view=categories' ? { ...to, via: { view: 0 } } : to

export function siblingsHoldStill(family: Family) {
  test.describe(`${family.name}: siblings hold still`, { tag: family.tag }, () => {
    for (const width of WIDTHS)
      for (const locale of ['en', 'vi'] as const)
        for (const state of STATES)
          test(`${width}px, ${locale}, answers ${state}`, async ({ page, context, baseURL }) => {
            test.setTimeout(240_000)
            await context.addCookies([{ name: 'locale', value: locale, url: baseURL! }])
            await page.emulateMedia({ reducedMotion: 'reduce' })
            await page.setViewportSize({ width, height: width < 768 ? 844 : 900 })
            const reads = trackReads(page)
            // No notice during the walk; at its end the page is loaded again and
            // the notice comes once that page has been drawn.
            let notice: Promise<void> | null = null
            await page.route(/\/api\/v1\/threat-intel\/freshness$/, async (route) => {
              await notice
              await route
                .fulfill({
                  json: notice ? LATE_NOTICE : { stale: false, reasons: [], sources: [] },
                })
                .catch(() => {})
            })

            await page.goto(family.pages[0].path)
            await expect(page.locator('main h1')).toBeVisible({ timeout: 45_000 })
            await expect(
              page.locator('main nav[data-slot="page-tabs"], main [role="tablist"]').first()
            ).toBeVisible({ timeout: 30_000 })
            await page.waitForTimeout(1500)
            const first = await shot(page)
            const { release } = await answerAs(page, state)

            const problems: string[] = []
            const compare = (what: string, a: Shot, b: Shot) => {
              for (const [part, px] of Object.entries(moved(a.boxes, b.boxes)))
                problems.push(`${what}: ${part} moved ${px} px`)
            }
            const leads: string[] = []
            let from = family.pages[0].path
            let last: Shot = first
            for (const next of walk(family.pages)) {
              const { before, frames, after } = await switchTo(page, wayInto(next, from), () =>
                state === 'held' ? page.waitForTimeout(700) : reads.settled()
              )
              const step = `${from} to ${next.path}`
              frames.forEach((frame) => compare(step, before, frame))
              compare(`${step}, settled`, before, after)
              // The row of tabs may be swiped along the way; all else is one place.
              compare(
                `${next.path} against ${family.pages[0].path}`,
                exceptTabs(first),
                exceptTabs(after)
              )
              if (family.lead) {
                const height = width < 768 ? 36 : 32
                if (!after.lead) leads.push(`${next.path} has no lead row`)
                else if (after.lead.h !== height && after.lead.lines === 1)
                  leads.push(`${next.path}: the lead is ${after.lead.h} px, not ${height}`)
              }
              from = next.path
              last = after
            }

            // The held answers arrive, then a notice: still nothing moves.
            release()
            await reads.settled()
            compare('late answers', last, await shot(page))
            let sendNotice = () => {}
            notice = new Promise<void>((resolve) => (sendNotice = resolve))
            await page.reload()
            await expect(page.locator('main h1')).toBeVisible({ timeout: 45_000 })
            await page.waitForTimeout(500)
            await reads.settled()
            const quiet = await shot(page)
            sendNotice()
            await expect(page.getByTestId('feed-freshness-banner')).toBeVisible({ timeout: 30_000 })
            compare('late notice', quiet, await shot(page))

            await test.info().attach('movement', {
              body: JSON.stringify({ family: family.name, width, locale, state, problems, leads }),
              contentType: 'application/json',
            })
            expect([...new Set([...problems, ...leads])]).toEqual([])
          })
  })
}
