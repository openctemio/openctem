import { test, expect } from '../fixtures/authenticated-page'
import type { Page } from '@playwright/test'
import { FIELD_EDGE_EXCEPTIONS, findFieldEdges, type FieldEdges } from '../helpers/field-edges'

/**
 * Fields fill their column (server/docs/specs/fields-fill-their-column.md):
 * on every form page, and in the dialogs below, each full-size field ends
 * where its section, card or dialog ends, and no field is longer than 60rem.
 * The check itself is in helpers/field-edges.ts; its self-test is
 * 75-field-edges-detector.spec.ts.
 *
 * A new settings page or form page is added to PAGES.
 */
const PAGES = [
  '/account',
  '/account/preferences',
  '/pentest/findings/new',
  '/programs/new',
  '/settings/ai',
  '/settings/api-keys',
  '/settings/approvals',
  '/settings/asset-lifecycle',
  '/settings/asset-sources',
  '/settings/branch-status',
  '/settings/emerging-threats',
  '/settings/finding-lifecycle',
  '/settings/general',
  '/settings/license-policy',
  '/settings/pentest/templates/new',
  '/settings/risk-scoring',
  '/settings/scanning/content',
  '/settings/scanning/identification',
  '/settings/scope',
  '/settings/security',
  '/settings/sign-in',
  '/settings/vulnerability-matching',
]

/** A page and the button that opens its form in a dialog. */
const DIALOGS: [string, RegExp][] = [
  ['/settings/sla-policies', /^new policy$/i],
  ['/settings/api-keys', /^generate api key$/i],
  ['/settings/scanning/tools', /^add tool$/i],
  ['/campaigns', /^new campaign$/i],
  ['/business-services', /^new service$/i],
]

const WIDTHS = [1440, 1920, 2560]
const LONGEST = 960

const longFields = (page: Page, scope: string) =>
  page.evaluate(
    ([scope, max]) =>
      Array.from(
        document.querySelectorAll(
          `${scope} :is(input:not([type=hidden],[type=checkbox],[type=radio],[type=range]),select,textarea,[role=combobox])`
        )
      )
        .map((f) => [f.id || f.getAttribute('aria-label') || f.tagName, f.clientWidth] as const)
        .filter(([, w]) => w > max)
        .map(([n, w]) => `${n} is ${w} px long`),
    [scope, LONGEST] as const
  )

const settled = async (page: Page) => {
  await page.waitForLoadState('networkidle')
  await expect(page.locator('main [data-slot=skeleton]')).toHaveCount(0)
}

function kept(route: string, found: FieldEdges): FieldEdges {
  const allowed = FIELD_EDGE_EXCEPTIONS[route] ?? []
  return {
    ...found,
    endGap: found.endGap.filter((l) => !allowed.some((a) => l.startsWith(`"${a.field}"`))),
  }
}

for (const route of PAGES) {
  test(`fields end with their section: ${route}`, { tag: ['@shell'] }, async ({ page }) => {
    await page.goto(route)
    await settled(page)
    for (const width of WIDTHS) {
      await page.setViewportSize({ width, height: 900 })
      expect
        .soft(kept(route, await findFieldEdges(page)), `${route} at ${width} px`)
        .toEqual({ endGap: [], controlGap: [] })
      expect.soft(await longFields(page, 'main'), `${route} at ${width} px`).toEqual([])
    }
    await page.setViewportSize({ width: 390, height: 844 })
    const over = await page.evaluate(() => document.documentElement.scrollWidth - innerWidth)
    expect.soft(over, `${route} scrolls sideways at 390 px`).toBeLessThanOrEqual(0)
  })
}

for (const [route, button] of DIALOGS) {
  test(`fields end with their dialog: ${route}`, { tag: ['@shell'] }, async ({ page }) => {
    await page.setViewportSize({ width: 1440, height: 900 })
    await page.goto(route)
    await settled(page)
    await page.getByRole('button', { name: button }).first().click()
    await expect(page.getByRole('dialog')).toBeVisible()
    expect(await findFieldEdges(page, '[role=dialog]')).toEqual({ endGap: [], controlGap: [] })
  })
}
