import { test, expect } from '../fixtures/authenticated-page'

/**
 * Organization settings > AI > Assistant (docs:
 * server/docs/architecture/ai-assistant-settings.md). Nothing is turned on
 * here: the switch is only looked at, and the limit that is saved is lower.
 */

const TAB = '/settings/ai?tab=assistant'
const OFF = 'Off: nobody can ask until it is turned on here.'

for (const width of [1440, 390]) {
  test(`says that it is off at ${width}`, { tag: ['@settings'] }, async ({ page }) => {
    await page.setViewportSize({ width, height: 900 })
    await page.goto(TAB)
    const members = page.getByRole('switch', { name: 'Members can ask' })
    await expect(members).not.toBeChecked({ timeout: 30_000 })
    await expect(page.getByText(OFF)).toBeVisible()
    await members.click()
    await expect(page.getByText(OFF)).toBeHidden()
    await expect(page.locator('[data-slot="settings-save-bar"]')).toBeVisible()
    await members.click()
    await expect(page.getByText(OFF)).toBeVisible()
    expect(
      await page.evaluate(
        () => document.documentElement.scrollWidth - document.documentElement.clientWidth
      ),
      'nothing scrolls sideways'
    ).toBeLessThanOrEqual(0)
  })
}

test('a lower limit is saved and read back', { tag: ['@settings'] }, async ({ page }) => {
  await page.goto(TAB)
  const hourly = page.getByLabel('Questions an hour')
  await expect(hourly).toBeVisible({ timeout: 30_000 })
  const before = Number(await hourly.inputValue())
  const lower = String(before > 1 ? before - 1 : 50)
  await hourly.fill(lower)
  await page
    .locator('[data-slot="settings-save-bar"]')
    .getByRole('button', { name: /^Save/ })
    .click()
  await expect(page.locator('[data-slot="settings-save-bar"]')).toBeHidden()
  await page.reload()
  await expect(page.getByLabel('Questions an hour')).toHaveValue(lower, { timeout: 30_000 })
})
