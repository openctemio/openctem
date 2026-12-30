import type { Page } from '@playwright/test'

/**
 * Opens one of the person's saved views of Findings the way they do: the
 * list's title, then the view in the list it opens.
 */
export async function openSavedViewFromTitle(page: Page, name: string): Promise<void> {
  await page.getByTestId('view-picker').click()
  await page
    .getByRole('dialog', { name: 'Findings views' })
    .getByRole('button', { name, exact: true })
    .click()
}
