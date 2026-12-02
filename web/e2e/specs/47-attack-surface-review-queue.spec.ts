import { test, expect } from '../fixtures/authenticated-page'

/**
 * Attack surface › Review as a decision queue (the shared `DecisionQueue`):
 * the decisions list beside the selected reason's rows, using the full
 * width; "All waiting names" and "Not ours" are entries of the same list;
 * the old links (?all=1, ?tab=rejected) open them; on a phone the list is
 * the page and an entry opens as a full view with Back.
 */

test.describe('Review, desktop', { tag: ['@attack-surface'] }, () => {
  test('the list and the pane side by side, using the full width', async ({ page }) => {
    await page.setViewportSize({ width: 1440, height: 900 })
    await page.goto('/attack-surface/review')
    const queue = page.getByTestId('review-queue')
    await expect(queue).toHaveAttribute('data-layout', 'split', { timeout: 30_000 })
    const list = page.getByRole('navigation', { name: 'Decisions' })
    await expect(list.getByTestId('decision-reason-waiting')).toBeVisible()
    await expect(list.getByTestId('decision-reason-rejected')).toBeVisible()
    const detail = queue.locator('[data-slot="decision-queue-detail"]')
    await expect(detail).toBeVisible({ timeout: 30_000 })
    const [q, d] = await Promise.all([queue.boundingBox(), detail.boundingBox()])
    expect(Math.abs(d!.x + d!.width - (q!.x + q!.width))).toBeLessThanOrEqual(2)
    // No "Show all items" toggle any more: the list holds every entry.
    await expect(page.getByRole('button', { name: 'Show all items' })).toHaveCount(0)
  })

  for (const [qs, id] of [
    ['?tab=rejected', 'rejected'],
    ['?all=1', 'waiting'],
  ] as const) {
    test(`the old link ${qs} opens ${id}`, async ({ page }) => {
      await page.setViewportSize({ width: 1440, height: 900 })
      await page.goto(`/attack-surface/review${qs}`)
      await expect(page.getByTestId(`decision-reason-${id}`)).toHaveAttribute(
        'aria-current',
        'page',
        { timeout: 30_000 }
      )
      await expect(page.locator('[data-slot="decision-queue-detail"]')).toHaveAttribute(
        'data-reason',
        id
      )
    })
  }

  test('an entry is kept in the address: reload and Back', async ({ page }) => {
    await page.setViewportSize({ width: 1440, height: 900 })
    await page.goto('/attack-surface/review?reason=waiting')
    await page.getByTestId('decision-reason-rejected').click()
    await expect(page).toHaveURL(/reason=rejected/)
    await page.reload()
    await expect(page.getByTestId('decision-reason-rejected')).toHaveAttribute(
      'aria-current',
      'page'
    )
    await page.goBack()
    await expect(page).toHaveURL(/reason=waiting/)
  })
})

test.describe('Review, phone', { tag: ['@attack-surface', '@phone'] }, () => {
  test.use({ viewport: { width: 390, height: 844 }, isMobile: true, hasTouch: true })

  test('the list is the page; an entry opens as a full view with Back', async ({ page }) => {
    await page.goto('/attack-surface/review')
    const queue = page.getByTestId('review-queue')
    await expect(queue).toHaveAttribute('data-layout', 'pushed', { timeout: 30_000 })
    await page.getByTestId('decision-reason-rejected').click()
    await expect(page.getByRole('navigation', { name: 'Decisions' })).toHaveCount(0)
    await expect(queue.locator('[data-slot="decision-queue-detail"]')).toBeVisible()
    const overflow = await page.evaluate(
      () => document.documentElement.scrollWidth - document.documentElement.clientWidth
    )
    expect(overflow).toBeLessThanOrEqual(1)
    await page.getByRole('link', { name: 'Review' }).first().click()
    await expect(page.getByRole('navigation', { name: 'Decisions' })).toBeVisible()
  })
})
