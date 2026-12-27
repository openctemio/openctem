import type { Page } from '@playwright/test'
import { test, expect } from '../fixtures/authenticated-page'
import { touchReach } from '../helpers/touch'

/**
 * On a phone every control on an asset card has a 44 px touch target of its
 * own: the open findings link, the buttons of the facts line under it, the row
 * menu and the checkbox. Two lines whose targets reach into each other give one
 * of them less: the "+N" button covered the lower part of the findings link.
 */

const SERVICE = 'https://e2e-edge.example.com'

/**
 * The seeded service with facts, given open findings and an address of an edge
 * provider in the answer of the list. Two facts fit on a card: without its HTTP
 * status the provider's button is one of them, so the card has every control.
 */
async function cardWithEveryControl(page: Page) {
  await page.route(
    (url) => url.pathname === '/api/v1/assets' && url.searchParams.get('with_triage') === 'true',
    async (route) => {
      const res = await route.fetch()
      const body = (await res.json()) as {
        data: {
          name: string
          finding_count: number
          edge?: unknown
          properties?: Record<string, unknown>
        }[]
      }
      const row = body.data.find((a) => a.name === SERVICE)
      if (row) {
        row.finding_count = 126
        row.edge = { provider: 'CDN', class: 'cdn', address: '192.0.2.10' }
        delete row.properties?.status_code
      }
      await route.fulfill({ response: res, json: body })
    }
  )
  await page.goto('/assets')
  const card = page.getByTestId('asset-phone-card').filter({ hasText: SERVICE })
  // The CI seed creates the service.
  await expect(card.locator('[data-slot="open-findings-link"]')).toBeVisible()
  await expect(card.locator('button[data-slot="edge-chip"]')).toBeVisible()
  await expect(card.locator('[data-slot="facts-more"]')).toBeVisible()
  return card
}

for (const locale of ['en', 'vi'] as const) {
  for (const width of [390, 360]) {
    test(
      `every control on an asset card has its own 44 px target at ${width}px (${locale})`,
      { tag: ['@assets', '@phone'] },
      async ({ page, baseURL }, info) => {
        await page.context().addCookies([{ name: 'locale', value: locale, url: baseURL! }])
        await page.setViewportSize({ width, height: 844 })
        const card = await cardWithEveryControl(page)

        // The button that opens the card is the whole card.
        const controls = card.locator(
          'a:visible, button:visible:not([data-slot="asset-card-open"]), [role="checkbox"]:visible'
        )
        const check = async (state: string, atLeast: number) => {
          const small: string[] = []
          const all = await controls.all()
          expect(all.length, `controls ${state}`).toBeGreaterThanOrEqual(atLeast)
          for (const control of all) {
            const name = await control.evaluate(
              (el) => el.getAttribute('aria-label') ?? el.textContent ?? ''
            )
            const reach = await touchReach(control)
            if (reach.width < 44 || reach.height < 44)
              small.push(`${name.trim()}: ${reach.width} x ${reach.height}`)
          }
          expect(small, `targets under 44 px ${state}`).toEqual([])
        }
        await info.attach(`asset-card-${width}-${locale}.png`, {
          body: await card.screenshot(),
          contentType: 'image/png',
        })
        await check('at rest', 4)

        // Select mode adds the checkbox.
        await page
          .locator('main')
          .getByRole('button', { name: /^(More actions|Thao tác khác)$/ })
          .filter({ visible: true })
          .click()
        await page
          .locator('[role="menuitem"], [data-slot="action-sheet-row"]')
          .filter({ visible: true })
          .first()
          .click()
        await expect(card.getByRole('checkbox')).toBeVisible()
        await check('in select mode', 4)
      }
    )
  }
}
