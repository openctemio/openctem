import type { Page } from '@playwright/test'
import { test, expect } from '../fixtures/authenticated-page'

/**
 * Label and value rows on a phone: a value that fits stands at the end of its
 * label's line; one that does not fit on one line stands under its label and
 * reads from the left. A rule stands between rows, never after the last one
 * (the section or the card has its own). Before, a long value wrapped beside its label with a
 * ragged left edge. The rows get their long value here, so the check does not
 * depend on the seed.
 */
async function rows(page: Page) {
  return page.locator('main [data-slot="property-row"]').evaluateAll((all) =>
    all
      .filter((row) => row.getBoundingClientRect().height > 0)
      .map((row) => {
        const [dt, dd] = [row.querySelector('dt')!, row.querySelector('dd')!]
        return {
          label: dt.textContent,
          under: dd.getBoundingClientRect().top >= dt.getBoundingClientRect().bottom - 1,
          align: getComputedStyle(dd).textAlign,
          items: getComputedStyle(dd).alignItems,
          rule: parseFloat(getComputedStyle(row).borderBottomWidth) > 0,
          // Nothing of the same list comes after it.
          last:
            row === row.parentElement!.lastElementChild &&
            !row.closest('[data-slot="property-group"]:not(:last-child)'),
          sideways: row.scrollWidth > row.clientWidth + 1,
        }
      })
  )
}

test.describe('Property rows on a phone', { tag: ['@findings'] }, () => {
  test('a value that does not fit stands under its label, from the left', async ({ page }) => {
    await page.setViewportSize({ width: 390, height: 844 })
    await page.goto('/findings')
    const link = page.locator('main a[href^="/findings/"]').first()
    await expect(link).toBeVisible({ timeout: 30_000 })
    await page.goto((await link.getAttribute('href'))!)
    const row = page.locator('main [data-slot="property-row"]').first()
    await expect(row).toBeVisible({ timeout: 30_000 })

    const fold = page.locator('main [data-slot="property-fold"][aria-expanded="false"]')
    if (await fold.first().isVisible()) await fold.first().click()
    const before = await rows(page)
    expect(before.some((r) => r.last)).toBe(true)
    expect(before.some((r) => !r.under)).toBe(true)
    for (const r of before) {
      expect(r.sideways, `${r.label}: sideways`).toBe(false)
      expect(r.rule, `${r.label}: rule below`).toBe(!r.last)
      expect(r.align, `${r.label}: text`).toBe(r.under ? 'start' : 'end')
      expect(r.items, `${r.label}: lines`).toMatch(r.under ? /start$/ : /end$/)
    }

    const value = row.locator('dd')
    const put = (text: string) => value.evaluate((dd, s) => void (dd.textContent = s), text)
    await put('Host names and domains, IP addresses, e-mail addresses, user names, secrets')
    await expect(row).toHaveAttribute('data-under', '')
    await expect(value).toHaveCSS('text-align', 'start')
    const label = (await row.locator('dt').boundingBox())!
    const box = (await value.boundingBox())!
    expect(box.y).toBeGreaterThanOrEqual(label.y + label.height - 1)
    expect(Math.abs(box.x - label.x)).toBeLessThanOrEqual(1)

    await put('Short')
    await expect(row).not.toHaveAttribute('data-under')
    await expect(value).toHaveCSS('text-align', 'end')
  })
})
