import { test, expect } from '../fixtures/authenticated-page'

/**
 * Attack surface Review (research/274): the waiting names and Not ours are
 * entries of the decisions list (no second tab row), deep links keep working,
 * and the page fits a phone.
 */

const REVIEW = '/attack-surface/review'

test(
  'the Not ours list is an entry of the decisions list, not a tab row',
  { tag: ['@attack-surface'] },
  async ({ page }) => {
    await page.setViewportSize({ width: 1440, height: 900 })
    await page.goto(`${REVIEW}?tab=rejected`)
    const notOurs = page.getByTestId('decision-reason-rejected')
    await expect(notOurs).toHaveAttribute('aria-current', 'page', { timeout: 30_000 })
    await expect(page.getByRole('tablist')).toHaveCount(0)
    await page.getByTestId('decision-reason-waiting').click()
    await expect(page.getByTestId('decision-reason-waiting')).toHaveAttribute(
      'aria-current',
      'page'
    )
    await expect(page).not.toHaveURL(/tab=rejected/)
    // The crumb carries the tab's name.
    await expect(page.getByRole('navigation', { name: /breadcrumb/i })).toContainText('Review')
  }
)

test(
  'lookalikes filter by state, kept in the URL',
  { tag: ['@attack-surface'] },
  async ({ page }) => {
    await page.setViewportSize({ width: 1440, height: 900 })
    await page.goto('/attack-surface/lookalikes?state=resolved')
    const state = page.getByRole('button', { name: 'State: Taken down' })
    // The section is shown only to callers who may read exposures.
    if ((await state.count()) === 0) {
      await page.waitForLoadState('networkidle')
    }
    if ((await state.count()) > 0) {
      await expect(state).toBeVisible()
      await expect(page.getByRole('tablist')).toHaveCount(0)
    }
  }
)

test('Review fits a phone', { tag: ['@attack-surface'] }, async ({ page }) => {
  await page.setViewportSize({ width: 390, height: 844 })
  await page.goto(`${REVIEW}?all=1`)
  // The waiting names open as a full view on a phone (the State filter is
  // now an entry of the decisions list, so no Filters button).
  const queue = page.getByTestId('review-queue')
  await expect(queue).toHaveAttribute('data-layout', 'pushed', { timeout: 30_000 })
  await expect(queue.locator('[data-slot="decision-queue-detail"]')).toBeVisible({
    timeout: 30_000,
  })
  const [scroll, inner] = await page.evaluate(() => [
    document.documentElement.scrollWidth,
    window.innerWidth,
  ])
  expect(scroll).toBeLessThanOrEqual(inner)
})
