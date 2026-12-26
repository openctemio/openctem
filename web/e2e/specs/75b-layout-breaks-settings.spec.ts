import { test, expect } from '../fixtures/authenticated-page'
import { layoutRoutes, modelChange } from '../helpers/layout-breaks'

/**
 * Layout breaks on the settings pages, with the hard rows the settings
 * answers need (risk scoring, scan approval, tool sources). The checks are in
 * helpers/layout-breaks.ts; see 75a-layout-breaks-lists.spec.ts for the split.
 */
layoutRoutes('Layout breaks: settings', { tag: ['@phone', '@shell'] }, [
  '/settings/service-accounts',
  '/settings/general',
  '/settings/members',
  '/settings/roles',
  '/settings/audit-log',
  '/settings/api-keys',
  '/settings/security',
  '/settings/scope',
  '/settings/integrations',
  '/settings/risk-scoring',
  '/settings/scanning/scan-approval',
  '/settings/sla-policies',
  '/settings/scanning/tool-sources',
  '/settings/teams',
])

test(
  'a long asset name keeps every finding count of the model change on the page',
  { tag: ['@phone', '@settings'] },
  async ({ page }) => {
    await page.route('**/api/v1/tenants/*/settings/risk-scoring/last-model-change', (r) =>
      r.fulfill({ json: modelChange() })
    )
    for (const width of [390, 1440]) {
      await page.setViewportSize({ width, height: 900 })
      await page.goto('/settings/risk-scoring')
      const section = page.locator('section[aria-labelledby=priority-model-change]')
      await expect(section.getByRole('listitem')).toHaveCount(5, { timeout: 60_000 })
      await section.getByRole('button', { name: 'Show more' }).click()
      await expect(section.getByRole('listitem')).toHaveCount(20)
      const outside = await section.evaluate((el) => {
        const edge = el.getBoundingClientRect().right
        return [...el.querySelectorAll('li > :last-child')]
          .filter((c) => c.getBoundingClientRect().right > edge + 1)
          .map((c) => c.textContent)
      })
      expect(outside, `finding counts past the edge at ${width}`).toEqual([])
      // The page is for settings: the report of one change comes after them.
      await expect(page.locator('main h2').last()).toHaveAttribute('id', 'priority-model-change')
    }
  }
)
