import type { Locator, Page } from '@playwright/test'
import { test, expect } from '../fixtures/authenticated-page'

/**
 * After Escape the keyboard focus is back on what opened the menu, popover,
 * dialog or sheet, with motion on: the surface is still in the page while it
 * leaves, and holds the focus until it has gone.
 */

/** Notes whether a leaving surface was seen with the focus still inside it. */
async function watchLeaving(page: Page) {
  await page.evaluate(() => {
    const state = Object.assign(window, { __heldFocus: false })
    new MutationObserver(() => {
      const active = document.activeElement
      const leaving = active?.closest('[data-state="closed"][role]')
      if (leaving && !leaving.matches('button')) state.__heldFocus = true
    }).observe(document.body, { attributes: true, subtree: true, attributeFilter: ['data-state'] })
  })
}
const heldFocus = (page: Page) =>
  page.evaluate(() => (window as unknown as { __heldFocus: boolean }).__heldFocus)

interface Case {
  name: string
  width: number
  opener: (page: Page) => Locator
  surface: string
}

const CASES: Case[] = [
  {
    name: 'a menu',
    width: 1440,
    opener: (page) => page.locator('[data-slot="header-create"]'),
    surface: '[data-slot="dropdown-menu-content"]',
  },
  {
    name: 'a popover',
    width: 1440,
    opener: (page) => page.locator('[data-slot="add-filter"]:visible').first(),
    surface: '[data-slot="popover-content"]',
  },
  {
    name: 'a dialog',
    width: 1440,
    opener: (page) => page.getByRole('button', { name: 'Add finding', exact: true }),
    surface: '[data-slot="dialog-content"]',
  },
  {
    name: 'a sheet',
    width: 390,
    opener: (page) => page.locator('[data-slot="filter-button"]:visible').first(),
    surface: '[data-slot="filter-sheet"]',
  },
]

for (const c of CASES) {
  test(`${c.name} gives the focus back after Escape`, { tag: ['@shell'] }, async ({ page }) => {
    await page.setViewportSize({ width: c.width, height: 900 })
    await page.goto('/findings')
    const opener = c.opener(page)
    await expect(opener).toBeVisible({ timeout: 30_000 })
    await opener.click()
    const surface = page.locator(c.surface)
    await expect(surface).toBeVisible()
    await page.waitForTimeout(700)
    await watchLeaving(page)
    await page.keyboard.press('Escape')
    await expect(surface).toHaveCount(0)
    expect(await heldFocus(page), 'it left with the focus still in it').toBe(true)
    await expect(opener).toBeFocused()
  })
}

test(
  'a dialog opened from a menu item gives the focus back to the menu button',
  { tag: ['@shell'] },
  async ({ page }) => {
    await page.setViewportSize({ width: 1440, height: 900 })
    await page.goto('/findings')
    const more = page.getByRole('button', { name: 'More actions', exact: true })
    await expect(more).toBeVisible({ timeout: 30_000 })
    await more.click()
    await page.getByRole('menuitem', { name: 'Import results' }).click()
    const dialog = page.getByRole('dialog')
    await expect(dialog).toBeVisible()
    await page.waitForTimeout(700)
    // The menu has gone and did not take the focus from the dialog.
    expect(await dialog.evaluate((el) => el.contains(document.activeElement))).toBe(true)
    await page.keyboard.press('Escape')
    await expect(dialog).toHaveCount(0)
    await expect(more).toBeFocused()
  }
)

test(
  'a dialog opened from a dialog: each gives the focus back to its own opener',
  { tag: ['@shell'] },
  async ({ page }) => {
    await page.setViewportSize({ width: 1440, height: 900 })
    await page.goto('/findings')
    const add = page.getByRole('button', { name: 'Add finding', exact: true })
    await expect(add).toBeVisible({ timeout: 30_000 })
    await add.click()
    const dialog = page.locator('[data-slot="dialog-content"]')
    await expect(dialog).toBeVisible()
    await page.waitForTimeout(500)
    const field = dialog.getByRole('textbox').first()
    await field.fill('Typed text')
    await page.keyboard.press('Escape')
    const ask = page.getByRole('alertdialog')
    await expect(ask).toBeVisible()
    await page.waitForTimeout(500)
    await page.keyboard.press('Escape')
    await expect(ask).toHaveCount(0)
    await expect(field).toBeFocused()

    await page.keyboard.press('Escape')
    await ask.getByRole('button', { name: 'Discard' }).click()
    await expect(dialog).toHaveCount(0)
    await expect(add).toBeFocused()
  }
)

for (const width of [1440, 390]) {
  test(
    `a dialog opened from a drawer gives the focus back to its button inside at ${width}`,
    { tag: ['@shell', '@findings'] },
    async ({ page }) => {
      await page.setViewportSize({ width, height: 900 })
      await page.goto('/findings')
      await page.waitForLoadState('networkidle')
      await page
        .getByRole('link', { name: /E2E finding.*, view details$/ })
        .first()
        .click()
      const drawer = page.locator('[data-slot="detail-sheet"]')
      await expect(drawer).toBeVisible()
      const watchers = drawer.getByTestId('watchers-summary')
      await watchers.scrollIntoViewIfNeeded()
      await watchers.click()
      const dialog = page.getByRole('dialog', { name: /^Watchers/ })
      await expect(dialog).toBeVisible()
      await page.waitForTimeout(500)
      await page.keyboard.press('Escape')
      await expect(dialog).toHaveCount(0)
      await expect(watchers).toBeFocused()
      await expect(drawer).toBeVisible()
    }
  )
}
