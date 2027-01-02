import type { Page } from '@playwright/test'
import { test, expect } from '../fixtures/authenticated-page'
import { axeRuleViolations } from '../helpers/axe'

/**
 * Sensors list (docs/specs/sensors-page.md): the default columns fit 1440px
 * with no sideways scroll, a row says why it needs attention under its state
 * (the seed's e2e-sensor requires a local policy it does not have), and the
 * row menu offers Remove. At 390px the page never scrolls sideways and the
 * phone card gives the same reason.
 *
 * Read-only: nothing is clicked that changes a sensor. Before each test the
 * seeded sensor sends one heartbeat, the seed's last one again: minutes after
 * the seed it would be overdue, and that is then the reason its row gives.
 */

const rowFor = (page: Page, name: string) =>
  page.getByRole('row').filter({ has: page.getByText(name, { exact: true }) })

async function openSensors(page: Page) {
  await page.goto('/sensors')
  await expect(page.getByRole('heading', { name: 'Sensors', level: 1 })).toBeVisible()
}

test.describe('Sensors list', { tag: ['@sensors'] }, () => {
  test.beforeEach(async ({ request }) => {
    const key = process.env.E2E_SENSOR_KEY
    expect(key, 'E2E_SENSOR_KEY (web/e2e/ci/seed.sh)').toBeTruthy()
    const api = process.env.E2E_API_BASE_URL ?? 'http://localhost:8080'
    const beat = await request.post(`${api}/api/v2/sensor/heartbeat`, {
      headers: { Authorization: `Bearer ${key}` },
      data: {
        status: 'online',
        version: 'v0.46.0',
        scanners: ['nuclei'],
        tools: [{ name: 'nuclei', kind: 'scanner', installed: true }],
        sdk: { name: 'openctem-sdk-go', version: 'v0.46.1-0.20261025003926-6373f2417870' },
        sensor: { name: 'openctem-sensor', version: 'v0.46.0' },
        local_policy: { state: 'absent', required: true },
      },
    })
    expect(beat.ok(), `heartbeat -> ${beat.status()}`).toBe(true)
  })

  test('1440px: the columns fit, the reason sits under the state, Remove in the menu', async ({
    page,
  }) => {
    await page.setViewportSize({ width: 1440, height: 1000 })
    await openSensors(page)
    const row = rowFor(page, 'e2e-sensor')
    await expect(row).toBeVisible({ timeout: 30_000 })

    const headers = (await page.getByRole('columnheader').allInnerTexts())
      .map((h) => h.trim())
      .filter(Boolean)
    // Zone is there once the organization has scan zones (the seed has none).
    expect(headers.filter((h) => h !== 'Zone')).toEqual([
      'Sensor',
      'Status',
      'Version',
      'Jobs',
      'Actions',
    ])
    if (headers.includes('Zone')) expect(headers[1]).toBe('Zone')

    // The table's scroll box does not scroll sideways.
    const overflow = await page.getByRole('table').evaluate((table) => {
      const box = table.parentElement as HTMLElement
      return box.scrollWidth - box.clientWidth
    })
    expect(overflow).toBeLessThanOrEqual(1)

    await expect(row.locator('[data-slot="sensor-reason"]')).toHaveText(
      'No local policy, network jobs refused'
    )
    // The reason is one line under the state, never a third.
    expect((await row.boundingBox())?.height).toBeLessThanOrEqual(56)

    await row.getByRole('button', { name: /Actions for e2e-sensor/ }).click()
    await expect(page.getByRole('menuitem', { name: 'Remove…', exact: true })).toBeVisible()
    await page.keyboard.press('Escape')
    // The menu fades out for a moment: axe reads the colours of a half
    // transparent menu as low contrast, so check once it is gone.
    await expect(page.getByRole('menu')).toBeHidden()

    expect(await axeRuleViolations(page, ['color-contrast', 'aria-allowed-attr'])).toEqual([])
  })

  test('390px: no sideways scroll, the card gives the same reason', async ({ page }) => {
    await page.setViewportSize({ width: 390, height: 844 })
    await openSensors(page)
    const card = page
      .locator('[data-slot="sensor-card"]')
      .filter({ hasText: 'e2e-sensor' })
      .filter({
        hasText: 'No local policy, network jobs refused',
      })
    await expect(card.first()).toBeVisible({ timeout: 30_000 })
    const sideways = await page.evaluate(
      () => document.documentElement.scrollWidth - document.documentElement.clientWidth
    )
    expect(sideways).toBeLessThanOrEqual(0)
  })
})
