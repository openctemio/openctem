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
  'risk scoring uses the width: figures side by side, presets in a grid, a full-width list',
  { tag: ['@phone', '@settings'] },
  async ({ page }) => {
    await page.route('**/api/v1/organization/settings/risk-scoring/last-model-change', (r) =>
      r.fulfill({ json: modelChange() })
    )
    for (const { width, figures, presets } of [
      { width: 390, figures: 2, presets: 1 },
      { width: 768, figures: 4, presets: 2 },
      { width: 1440, figures: 4, presets: 3 },
    ]) {
      await page.setViewportSize({ width, height: 900 })
      await page.goto('/settings/risk-scoring')
      const section = page.locator('section[aria-labelledby=priority-model-change]')
      const counts = section.locator('[data-slot=open-findings-link]:visible')
      await expect(counts).toHaveCount(5, { timeout: 60_000 })
      // Boxes whose top is the top of the first one.
      const firstRow = (els: Element[]) => {
        const tops = els.map((e) => Math.round(e.getBoundingClientRect().top))
        return tops.filter((y) => y === tops[0]).length
      }
      expect(
        await section.locator('[data-slot=metric-tile]').evaluateAll(firstRow),
        `figures in the first row at ${width}`
      ).toBe(figures)
      expect(
        await page.locator('section[aria-labelledby=risk-presets] label').evaluateAll(firstRow),
        `presets in the first row at ${width}`
      ).toBe(presets)
      // With a very long asset name every finding count stays on the page.
      const edge = await section.evaluate((e) => e.getBoundingClientRect().right)
      for (const box of await counts.evaluateAll((els) =>
        els.map((e) => e.getBoundingClientRect().right)
      ))
        expect(box, `a finding count at ${width}`).toBeLessThanOrEqual(edge + 1)
      // The clip of a one-line label leaves room for "g" and for Vietnamese marks.
      const cut = await page
        .locator('main [data-slot=tone-chip] > .truncate')
        .evaluateAll((els) => els.map((e) => e.scrollHeight - e.clientHeight))
      expect(cut.length, 'exposure labels').toBeGreaterThan(0)
      expect(Math.max(...cut), `cut exposure label at ${width}`).toBeLessThanOrEqual(0)
      // A switch stands 12 px before its text, a button right after its text or under it.
      const rows = await page.locator('main [data-slot=settings-row]').evaluateAll((els) =>
        els.flatMap((row) => {
          const control = row.querySelector('[data-slot=switch], [data-slot=button]')
          const text = row.firstElementChild?.getBoundingClientRect()
          if (!control || !text) return []
          const c = control.getBoundingClientRect()
          const isSwitch = control.getAttribute('data-slot') === 'switch'
          const gap = isSwitch
            ? text.left - c.right
            : c.top >= text.bottom
              ? 0
              : c.left - text.right
          return [{ isSwitch, gap: Math.round(gap) }]
        })
      )
      expect(rows.filter((r) => r.isSwitch).length, 'switch rows').toBeGreaterThan(0)
      expect(rows.filter((r) => !r.isSwitch).length, 'button rows').toBeGreaterThan(0)
      for (const { isSwitch, gap } of rows) {
        expect(gap, `gap of a control at ${width}`).toBeGreaterThanOrEqual(0)
        if (isSwitch) expect(gap, `gap after a switch at ${width}`).toBe(12)
        else expect(gap, `gap before a button at ${width}`).toBeLessThanOrEqual(24)
      }
      // The number fields of a group are level, whatever the length of their labels.
      if (width === 1440)
        for (const id of ['risk-exposure', 'risk-criticality']) {
          const tops = await page
            .locator(`section[aria-labelledby=${id}] [data-slot=settings-block]`)
            .evaluateAll((blocks) =>
              blocks.map(
                (b) =>
                  new Set(
                    [...b.querySelectorAll('input')].map((i) =>
                      Math.round(i.getBoundingClientRect().top)
                    )
                  ).size
              )
            )
          expect(
            tops.every((n) => n === 1),
            `level fields in ${id}`
          ).toBe(true)
        }
      // The page is for settings: the report of one change comes after them.
      await expect(page.locator('main h2').last()).toHaveAttribute('id', 'priority-model-change')
    }
  }
)
