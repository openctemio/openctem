import { test, expect } from '../fixtures/authenticated-page'
import { needsSeeded } from '../helpers/seed'

/**
 * On a phone the Filters sheet holds the fields of the toolbar and the list's
 * other filters: each filter once.
 */
// With a search text where an empty list has no toolbar yet.
const LISTS = [
  '/findings',
  '/assets',
  '/assets/groups',
  '/credentials?q=zz',
  '/exposures?q=zz',
  '/vulnerabilities?q=zz',
  '/exposures/vulnerabilities?tab=catalog&q=zz',
  '/emerging-threats',
  '/components?q=zz',
  '/attack-surface/exposures',
  '/attack-surface/technologies',
  '/attack-surface/certificates',
  '/scans',
  '/scans/runs',
  '/scans/workflows',
  '/sensors',
  '/settings/audit-log',
  '/settings/roles',
  '/settings/teams',
  '/settings/teams?tab=rules',
]

for (const locale of ['en', 'vi'] as const) {
  for (const path of LISTS) {
    test(
      `${path} shows each filter once at 390px (${locale})`,
      { tag: ['@shell', '@phone'] },
      async ({ page, baseURL }) => {
        await page.context().addCookies([{ name: 'locale', value: locale, url: baseURL! }])
        await page.setViewportSize({ width: 390, height: 844 })
        await page.goto(path)
        await page.waitForLoadState('networkidle')
        const filters = page
          .locator('[data-slot="filter-button"], [data-phone-filters]')
          .locator('visible=true')
          .first()
        const shown = await filters.waitFor({ timeout: 15_000 }).then(
          () => true,
          () => false
        )
        needsSeeded(shown, `a row on ${path}`)
        await filters.click()
        const sheet = page.getByRole('dialog')
        await expect(sheet).toBeVisible()
        await page.waitForTimeout(500)
        // A field reads "State: Open"; a section is a button that unfolds.
        const names = await sheet.evaluate((el) => [
          ...[...el.querySelectorAll('[data-slot="filter-select-trigger"]')]
            .filter((b) => b.checkVisibility())
            .map((b) => (b.getAttribute('aria-label') ?? '').split(':')[0].trim()),
          ...[...el.querySelectorAll('section > button[aria-expanded] > span:first-of-type')]
            .filter((b) => b.checkVisibility())
            .map((b) => (b.textContent ?? '').trim()),
        ])
        test.info().annotations.push({ type: 'filters', description: names.join(', ') })
        expect(names.filter((n, i) => names.indexOf(n) !== i)).toEqual([])
      }
    )
  }
}
