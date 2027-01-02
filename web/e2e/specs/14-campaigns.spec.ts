import { test, expect } from '../fixtures/authenticated-page'

/**
 * Campaigns of every kind on one page (server/docs/architecture/campaigns.md).
 * The CI seed creates one draft Fix campaign and puts one task in it: the old
 * Fix list URL lands on the page filtered to Fix, the campaign is under
 * Planned, reads as Plan, and its page lists that task.
 */
test(
  'the seeded Fix campaign is planned and opens its page with its task',
  { tag: ['@remediation', '@smoke'] },
  async ({ page }) => {
    await page.goto('/remediation/campaigns')
    await expect(page).toHaveURL(/\/campaigns\?kind=fix/)
    await expect(page.getByRole('heading', { name: 'Campaigns', level: 1 })).toBeVisible()

    // One tab row; a draft campaign is planned.
    await expect(page.getByRole('tablist')).toHaveCount(1)
    // With nothing active the page opens on the first tab that has a campaign, here
    // Planned. A tab the person chooses goes into the address, so it can be shared.
    const planned = page.getByRole('tab', { name: /Planned/ })
    await expect(planned).toHaveAttribute('aria-selected', 'true')
    await page.getByRole('tab', { name: /Active/ }).click()
    await expect(page).toHaveURL(/tab=active/)
    await planned.click()
    await expect(page).toHaveURL(/tab=planned/)
    const name = page.getByRole('link', { name: 'E2E remediation campaign' }).first()
    await expect(name).toBeVisible()
    await expect(
      page.locator('[data-slot="status-chip"]', { hasText: /^Plan$/ }).first()
    ).toBeVisible()

    await name.click()
    await expect(page).toHaveURL(/\/campaigns\/[^/?]+/)
    expect(new URL(page.url()).pathname).not.toContain('/remediation/')
    // The old address of a campaign still lands on its page.
    const id = new URL(page.url()).pathname.split('/').pop()
    await page.goto(`/remediation/campaigns/${id}`)
    await expect(page).toHaveURL(new RegExp(`/campaigns/${id}$`))
    expect(new URL(page.url()).pathname).not.toContain('/remediation/')
    await expect(page.getByRole('heading', { name: 'E2E remediation campaign' })).toBeVisible()
    await expect(page.getByText('Draft').first()).toBeVisible()
    await expect(page.getByText('E2E upgrade OpenSSH on the edge hosts')).toBeVisible()
    await expect(page.getByText('This campaign has no tasks yet')).toHaveCount(0)
  }
)

test(
  'New campaign offers the kinds the person may create, with their types',
  { tag: ['@remediation'] },
  async ({ page }) => {
    await page.goto('/campaigns')
    await page.getByRole('button', { name: 'New campaign' }).first().click()
    const dialog = page.getByTestId('new-campaign-dialog')
    await expect(dialog.getByText('What do you want to do?').first()).toBeVisible()
    await dialog.getByRole('radio', { name: /^Fix/ }).first().click()
    // The type is a select that lists only the types of the chosen kind.
    await dialog.getByRole('combobox', { name: 'Type' }).click()
    await expect(page.getByRole('option', { name: /Emergency response/ })).toBeVisible()
    await expect(page.getByRole('option', { name: /Red team/ })).toHaveCount(0)
    await page.keyboard.press('Escape')
    await dialog.getByRole('button', { name: 'Cancel' }).click()
    await expect(dialog).toHaveCount(0)
  }
)
