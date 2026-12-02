import { test, expect } from '../fixtures/authenticated-page'

/**
 * Attack surface Review (research/274): the count on the Review tab is the
 * number of decisions the page shows. Provider addresses are never a decision.
 */

const REVIEW = '/attack-surface/review'

test(
  'the Review count and the decisions page agree',
  { tag: ['@attack-surface'] },
  async ({ page }) => {
    await page.setViewportSize({ width: 1440, height: 900 })
    await page.goto(REVIEW)
    const tabs = page.getByRole('navigation', { name: 'Attack surface sections' })
    await expect(tabs).toBeVisible({ timeout: 30_000 })
    await page.waitForLoadState('networkidle')
    const review = tabs.getByRole('link', { name: /^Review/ })
    const label = (await review.innerText()).replace(/\s+/g, ' ').trim()
    const badge = Number(label.match(/(\d+)$/)?.[1] ?? '0')
    const nothing = page.getByText('Nothing to decide')
    if (badge === 0) {
      await expect(nothing).toBeVisible()
    } else {
      await expect(nothing).toHaveCount(0)
      // Something to decide: the Decisions list names at least one reason
      // that holds decisions (a count above zero), and the pane beside it
      // shows them as a table or a card, not the empty state.
      const list = page.getByRole('navigation', { name: 'Decisions' })
      await expect(list).toBeVisible({ timeout: 30_000 })
      await expect
        .poll(async () => {
          const counts = await list
            .locator(
              '[data-testid^="decision-count-"]:not([data-testid="decision-count-waiting"]):not([data-testid="decision-count-rejected"])'
            )
            .allInnerTexts()
          return counts.filter((c) => Number(c.replace(/[^\d]/g, '')) > 0).length
        })
        .toBeGreaterThan(0)
    }
  }
)

test('provider addresses show no ports', { tag: ['@attack-surface'] }, async ({ page }) => {
  await page.setViewportSize({ width: 1440, height: 900 })
  await page.goto(REVIEW)
  await page.waitForLoadState('networkidle')
  const note = page.getByTestId('decide-no-decision')
  // Only when the organization has addresses that need no decision.
  if ((await note.count()) === 0) return
  await note.getByRole('button', { name: 'View list' }).click()
  await expect(note.getByTestId('decide-address-list').first()).toBeVisible()
  await expect(note.getByText(/Open ports seen/)).toHaveCount(0)
})
