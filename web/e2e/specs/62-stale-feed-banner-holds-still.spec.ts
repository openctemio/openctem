/**
 * The "vulnerability data is out of date" notice arrives after the page has
 * drawn (its own request). Nothing in a list header may move once drawn, so
 * the notice takes no room in the page: with the freshness answer held back
 * and then stale, the title row and the toolbar keep their place.
 */
import { test, expect } from '../fixtures/authenticated-page'

const STALE = {
  stale: true,
  reasons: ['data_stale'],
  sources: ['kev', 'vulnfeed'],
  stale_since: new Date(Date.now() - 13 * 3600 * 1000).toISOString(),
}

for (const width of [1440, 390]) {
  test(
    `a late stale-data notice moves no list header at ${width}px`,
    { tag: ['@findings'] },
    async ({ page }) => {
      test.setTimeout(120_000)
      await page.emulateMedia({ reducedMotion: 'reduce' })
      await page.setViewportSize({ width, height: width < 768 ? 844 : 900 })
      let answer: (() => void) | null = null
      const held = new Promise<void>((resolve) => (answer = resolve))
      await page.route(/\/api\/v1\/threat-intel\/freshness$/, async (route) => {
        await held
        await route.fulfill({ json: STALE })
      })
      await page.goto('/findings')
      const head = page.locator('main [data-slot="list-title-row"]').first()
      await head.waitFor({ state: 'visible', timeout: 45_000 })
      await page.waitForTimeout(1500)
      const before = await head.boundingBox()
      expect(before, 'the title row is drawn').not.toBeNull()
      expect(await page.getByTestId('feed-freshness-banner').count()).toBe(0)

      answer!()
      await expect(page.getByTestId('feed-freshness-banner')).toBeVisible({ timeout: 30_000 })
      await page.waitForTimeout(500)
      const after = await head.boundingBox()
      expect(after, 'the title row stays drawn').not.toBeNull()
      expect(after!.x).toBe(before!.x)
      expect(after!.y).toBe(before!.y)
      expect(after!.width).toBe(before!.width)
      expect(after!.height).toBe(before!.height)

      // Nothing is covered: scrolled to the end, the page's last element sits
      // fully above the notice (and the notice is announced as an alert).
      const notice = page.locator('[data-slot="shell-notice"]')
      await expect(notice.getByRole('alert')).toBeVisible()
      const main = page.locator('main').first()
      await main.evaluate((el) => {
        let node: Element | null = el
        while (node && node.scrollHeight <= node.clientHeight + 1) node = node.parentElement
        ;(node ?? el).scrollTo(0, 1e7)
      })
      await page.waitForTimeout(500)
      const last = await main.evaluate((el) => {
        const items = Array.from(el.querySelectorAll<HTMLElement>('*')).filter(
          (n) => n.getBoundingClientRect().height > 0 && !n.closest('[data-slot="shell-notice"]')
        )
        const bottoms = items.map((n) => n.getBoundingClientRect().bottom)
        return Math.max(...bottoms)
      })
      const box = await notice.boundingBox()
      expect(box).not.toBeNull()
      expect(last).toBeLessThanOrEqual(box!.y + 1)
    }
  )
}
