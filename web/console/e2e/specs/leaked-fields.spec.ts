import { test, expect } from '@playwright/test'
import { checkAt } from '../../../e2e/helpers/page-anatomy'
import { wcagViolations } from '../../../e2e/helpers/axe'
import { STATE_FILE, ensureElevated } from '../helpers/session'

/**
 * System > Leaked credentials while old accounts hold readable fields: the
 * page at both sizes, and that nothing is encrypted before the administrator
 * ticked the backup, gave a reason and confirmed. The numbers and the run are
 * answered here: a fresh installation has none.
 */

const API = '**/api/v1/admin/settings/leaked-secret-storage'

test('old leaked accounts are encrypted only after the backup, a reason and a confirmation', async ({
  browser,
}) => {
  await ensureElevated(browser)
  const context = await browser.newContext({ storageState: STATE_FILE })
  const page = await context.newPage()
  const runs: unknown[] = []
  let left = 1200
  await page.route(`${API}/clear-fields`, (r) =>
    r.fulfill({ json: { accounts: left, organizations: 3, can_encrypt: true } })
  )
  await page.route(`${API}/encrypt`, (r) => {
    runs.push(r.request().postDataJSON())
    left = 0
    return r.fulfill({ json: { encrypted: 1200, skipped: 0, left: 0 } })
  })

  await page.goto('/system/leaked-credentials')
  const button = page.getByRole('button', { name: 'Encrypt them' })
  await expect(button).toBeVisible({ timeout: 30_000 })
  for (const vp of [
    { width: 390, height: 844 },
    { width: 1440, height: 900 },
  ]) {
    await page.setViewportSize(vp)
    await page.waitForTimeout(300)
    expect(await wcagViolations(page), `axe at ${vp.width}px`).toEqual([])
    await checkAt(page, '/system/leaked-credentials', vp.width, [], { allTables: true })
  }

  await expect(button).toBeDisabled()
  await page.getByRole('checkbox', { name: 'I made a backup of the database' }).click()
  await button.click()
  const dialog = page.getByRole('alertdialog')
  const confirm = dialog.getByRole('button', { name: 'Encrypt them' })
  await expect(confirm).toBeDisabled()
  await dialog.getByLabel('Reason').fill('old import')
  expect(runs, 'nothing ran before the confirmation').toEqual([])
  await confirm.click()
  await expect(page.getByText('1,200 accounts encrypted')).toBeVisible()
  await expect(button).toHaveCount(0)
  expect(runs).toEqual([{ backup_made: true, reason: 'old import' }])
  await context.close()
})
