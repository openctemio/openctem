import { expect, type Page } from '@playwright/test'
import { needsSeeded } from './seed'

/**
 * Opens Customize on the landing dashboard. A local stack may land on an
 * organization dashboard (not editable here):
 * E2E_DASHBOARD_CHOICE="personal:<id>" opens one of the user's own.
 */
export async function openDashboardEditor(page: Page) {
  const choice = process.env.E2E_DASHBOARD_CHOICE
  if (choice)
    await page.addInitScript((v) => {
      window.localStorage.setItem('openctem:dashboard-choice', v)
    }, choice)
  await page.goto('/')
  await expect(page.getByTestId('dashboard-freshness')).toBeVisible({ timeout: 45_000 })
  // A freshly seeded layout also shows a "Customize" link in its notice: the first is the header's.
  const button = page.getByRole('button', { name: 'Customize' }).first()
  if (await button.isVisible()) {
    await button.click()
  } else {
    await page.getByRole('button', { name: 'More dashboard actions' }).click()
    // A menu on a desktop, a bottom sheet of plain rows on a phone. Its rows
    // are drawn after it opens: wait for the item, never count at once.
    const item = page
      .getByRole('menuitem', { name: 'Customize' })
      .or(page.locator('[data-slot="action-sheet-row"]', { hasText: 'Customize' }))
    const editable = await item.waitFor({ timeout: 10_000 }).then(
      () => true,
      () => false
    )
    needsSeeded(editable, 'a landing dashboard the owner can edit')
    await item.click()
  }
  await expect(page.getByTestId('editor-chrome').first()).toBeVisible()
}
