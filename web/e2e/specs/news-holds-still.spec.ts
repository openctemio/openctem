import type { Page } from '@playwright/test'
import { test, expect } from '../fixtures/authenticated-page'
import { moved, shot, trackReads } from '../helpers/sibling-hold'
import { newsFor } from '../helpers/news-hold'

/**
 * News that arrives while a person is on a page (larger numbers, a new record)
 * moves nothing that sibling pages share (docs/ui-style-contract.md, "Pages
 * hold still"). A page that shows no news here is skipped, never passed.
 */

const WIDTHS = [1440, 1024, 390] as const

const PAGES = [
  '/assets',
  '/assets?view=categories',
  '/assets/attention',
  '/assets/groups',
  '/assets/changes',
  '/attack-surface',
  '/attack-surface/review',
  '/attack-surface/changes',
  '/attack-surface/exposures',
  '/attack-surface/technologies',
  '/scans',
  '/scans/runs',
  '/scans/workflows',
  '/scans/approvals',
  '/remediation',
  '/remediation/suggestions',
  '/remediation/tasks',
  '/scope',
  '/programs',
  '/scope/letters',
  '/settings/teams',
]

async function open(page: Page, path: string, width: number) {
  await page.emulateMedia({ reducedMotion: 'reduce' })
  await page.setViewportSize({ width, height: width < 768 ? 844 : 900 })
  const reads = trackReads(page)
  await page.goto(path)
  await expect(page.locator('main h1')).toBeVisible({ timeout: 45_000 })
  await page.waitForTimeout(800)
  await reads.settled()
  return reads
}

test.describe('News holds still: what sibling pages share', { tag: ['@shell', '@phone'] }, () => {
  for (const width of WIDTHS)
    for (const path of PAGES)
      test(`${path} at ${width}px: larger numbers move no tab, button or search row`, async ({
        page,
      }) => {
        test.setTimeout(120_000)
        const news = await newsFor(page)
        const reads = await open(page, path, width)
        const before = await shot(page)
        const said = await page.locator('main').innerText()
        const changed = await news.arrive(
          async () => (await page.locator('main').innerText()) !== said
        )
        await reads.settled()
        const after = await shot(page)
        await test.info().attach('news', {
          body: JSON.stringify({
            kind: 'shared',
            path,
            width,
            sent: news.sent(),
            changed,
            moved: moved(before.boxes, after.boxes),
            lead: [before.lead, after.lead],
          }),
          contentType: 'application/json',
        })
        expect(moved(before.boxes, after.boxes)).toEqual({})
        expect(after.lead).toEqual(before.lead)
        test.skip(
          !changed,
          `${path} showed no news: it is empty here or never asks again by itself`
        )
      })
})
