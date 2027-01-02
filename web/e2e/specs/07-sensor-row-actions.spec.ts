import type { Page } from '@playwright/test'
import { test, expect } from '../fixtures/authenticated-page'

/**
 * Sensor row actions act on the row they were picked from.
 *
 * Regression: the activate/deactivate mutations were bound to the sheet's
 * selected sensor. A row action selects its sensor and triggers in the same
 * handler, before React re-renders, so it hit the PREVIOUSLY selected sensor
 * (after viewing A, "Disable" on B disabled A while the toast named B),
 * or no sensor at all ("Can't trigger the mutation: missing key").
 *
 * Needs a tenant with at least two active sensors. The test restores what it
 * changes.
 */

const rowFor = (page: Page, name: string) =>
  page.getByRole('row').filter({ has: page.getByText(name, { exact: true }) })

async function openSensors(page: Page) {
  // The daemon list carries the row actions (the "All" list does not).
  await page.goto('/sensors?mode=daemon')
  await expect(page.getByRole('heading', { name: 'Sensors', level: 1 })).toBeVisible()
  await expect(page.getByRole('row').nth(1)).toBeVisible({ timeout: 30_000 })
}

/** Names of up to `n` sensors whose row offers "Pause" (status active). */
async function activeSensorNames(page: Page, n: number): Promise<string[]> {
  const names: string[] = []
  const rows = page.getByRole('row')
  const count = await rows.count()
  for (let i = 1; i < count && names.length < n; i++) {
    const row = rows.nth(i)
    if ((await row.getByText(/^(Paused|Removed)$/).count()) > 0) continue
    const name = (await row.locator('[data-slot="sensor-name"]').innerText()).trim()
    if (name) names.push(name)
  }
  return names
}

async function rowAction(page: Page, name: string, action: string) {
  await rowFor(page, name)
    .getByRole('button', { name: `Actions for ${name}` })
    .click()
  await page.getByRole('menuitem', { name: action, exact: true }).click()
}

// Pause asks first: when to resume, and why.
async function pauseFromRow(page: Page, name: string) {
  await rowAction(page, name, 'Pause…')
  await page.getByRole('dialog').getByRole('button', { name: 'Pause', exact: true }).click()
}

async function expectStatus(page: Page, name: string, paused: boolean) {
  const badge = rowFor(page, name).getByText('Paused', { exact: true })
  if (paused) await expect(badge).toBeVisible({ timeout: 15_000 })
  else await expect(badge).toHaveCount(0, { timeout: 15_000 })
}

test.describe('Sensor row actions', { tag: ['@sensors'] }, () => {
  test('Pause from the row menu acts on that row, not the last viewed sensor', async ({ page }) => {
    await openSensors(page)
    const [a, b] = await activeSensorNames(page, 2)
    test.skip(!a || !b, 'Needs two active sensors')

    // View A in the detail sheet, then close it: A becomes the selection.
    await rowFor(page, a).getByText(a, { exact: true }).click()
    await expect(page.getByRole('dialog')).toBeVisible()
    await page.keyboard.press('Escape')
    await expect(page.getByRole('dialog')).toBeHidden()

    await pauseFromRow(page, b)
    await expect(page.getByText(`Sensor "${b}" paused`)).toBeVisible()

    await page.reload()
    await expect(page.getByRole('row').nth(1)).toBeVisible({ timeout: 30_000 })
    await expectStatus(page, b, true)
    await expectStatus(page, a, false)

    // Resume B from its row (A is still the selection).
    await rowAction(page, b, 'Resume')
    await expect(page.getByText(`Sensor "${b}" resumed`)).toBeVisible()
    await page.reload()
    await expect(page.getByRole('row').nth(1)).toBeVisible({ timeout: 30_000 })
    await expectStatus(page, b, false)
    await expectStatus(page, a, false)
  })

  test('Pause works with nothing selected yet', async ({ page }) => {
    await openSensors(page)
    const [b] = await activeSensorNames(page, 1)
    test.skip(!b, 'Needs an active sensor')

    await pauseFromRow(page, b)
    await expect(page.getByText(`Sensor "${b}" paused`)).toBeVisible()
    await expect(page.getByText(/missing key/i)).toHaveCount(0)

    await page.reload()
    await expect(page.getByRole('row').nth(1)).toBeVisible({ timeout: 30_000 })
    await expectStatus(page, b, true)

    await rowAction(page, b, 'Resume')
    await expect(page.getByText(`Sensor "${b}" resumed`)).toBeVisible()
  })

  test('the new sensor key is labelled, and so are its show and copy buttons', async ({ page }) => {
    const name = `e2e-key-a11y-${Date.now()}`
    await openSensors(page)
    // The key install sits inside Add sensor, under the other ways to install.
    await page.getByRole('button', { name: 'Add sensor' }).first().click()
    const add = page.getByRole('dialog', { name: 'Add sensor' })
    await add.getByRole('button', { name: 'Other ways to install' }).click()
    await add.getByRole('button', { name: 'Install with an API key (old way)' }).click()
    const dialog = page.getByRole('dialog', { name: 'Install a sensor' })
    await dialog.getByRole('textbox', { name: 'Name' }).fill(name)
    await dialog.getByRole('button', { name: 'Create and show the command' }).click()

    // Step 2 shows the one-time key, masked, with labelled show/copy buttons.
    const key = dialog.getByRole('textbox', { name: 'API key', exact: true })
    await expect(key).toBeVisible({ timeout: 15_000 })
    await expect(key).toHaveAttribute('type', 'password')
    await dialog.getByRole('button', { name: 'Show API key' }).click()
    await expect(key).toHaveAttribute('type', 'text')
    await expect(dialog.getByRole('button', { name: 'Hide API key' })).toBeVisible()
    await expect(dialog.getByRole('button', { name: 'Copy API key' })).toBeVisible()
    await dialog.getByRole('button', { name: 'Close' }).first().click()
    // The key is shown once: closing asks for confirmation first.
    const guard = page.getByRole('alertdialog', { name: 'Close without copying the key?' })
    await guard.getByRole('button', { name: 'Close anyway' }).click()
    await expect(dialog).toBeHidden()

    // Clean up the sensor this test created.
    await expect(rowFor(page, name)).toBeVisible({ timeout: 30_000 })
    // A sensor is removed first, and only a removed one is deleted for good.
    await rowAction(page, name, 'Remove…')
    await page.getByRole('alertdialog').getByRole('button', { name: 'Remove', exact: true }).click()
    await page.getByRole('dialog').getByRole('button', { name: 'Done' }).click()
    await page.goto('/sensors?health=removed')
    await page.getByRole('button', { name: `Delete ${name} for good` }).click()
    // Permanent: the dialog asks for the sensor's name first.
    const confirm = page.getByRole('alertdialog')
    await confirm.getByRole('textbox').fill(name)
    await confirm.getByRole('button', { name: 'Delete for good', exact: true }).click()
    await expect(rowFor(page, name)).toHaveCount(0, { timeout: 15_000 })
  })
})
