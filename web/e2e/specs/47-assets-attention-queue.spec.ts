import type { Page } from '@playwright/test'
import { test, expect } from '../fixtures/authenticated-page'

/**
 * Assets › Needs attention as a decision queue (shared `DecisionQueue`):
 *
 * - From 1024 px the reasons list and the selected reason's rows sit side by
 *   side, and the rows take the rest of the content width (no dead strip at
 *   1440 or 2000 px).
 * - Opening a reason keeps it in the address; reload and Back keep the place.
 * - A bulk action runs in place: an asset created with no criticality is
 *   selected under "Criticality not set", set to High from the bulk bar, and
 *   leaves the list without leaving the page.
 * - Reasons at 0 never draw a card of their own: they fold into "All clear".
 * - On a phone the list is the page; a reason opens as a full view with Back.
 */

const NAME = `e2e-attention-${Date.now()}.example.test`

async function api(page: Page, method: 'POST' | 'DELETE', path: string, data?: unknown) {
  const res = await page.evaluate(
    async ({ method, path, data }) => {
      const csrf = document.cookie.match(/(?:^|; )csrf_token=([^;]+)/)?.[1] ?? ''
      const r = await fetch(path, {
        method,
        credentials: 'same-origin',
        headers: { 'Content-Type': 'application/json', 'X-CSRF-Token': decodeURIComponent(csrf) },
        body: data === undefined ? undefined : JSON.stringify(data),
      })
      return { status: r.status, body: await r.text() }
    },
    { method, path, data }
  )
  expect(res.status, `${method} ${path}: ${res.status} ${res.body}`).toBeLessThan(300)
  return res.body ? (JSON.parse(res.body) as { id?: string }) : {}
}

test.describe('Needs attention, desktop', { tag: ['@assets'] }, () => {
  test('the reason list and its rows side by side, using the full width', async ({ page }) => {
    for (const width of [1440, 2000]) {
      await page.setViewportSize({ width, height: 900 })
      await page.goto('/assets/attention')
      const queue = page.getByTestId('attention-queue')
      await expect(queue).toHaveAttribute('data-layout', 'split')
      const list = page.getByRole('navigation', { name: 'Reasons' })
      await expect(list).toBeVisible()
      const detail = queue.locator('[data-slot="decision-queue-detail"]')
      await expect(detail).toBeVisible({ timeout: 30_000 })
      // No dead room: list + gap + detail fill the queue's row.
      const [q, l, d] = await Promise.all([
        queue.boundingBox(),
        list.boundingBox(),
        detail.boundingBox(),
      ])
      expect(q && l && d, 'boxes').toBeTruthy()
      expect(Math.abs(d!.x + d!.width - (q!.x + q!.width))).toBeLessThanOrEqual(2)
      expect(l!.width).toBeLessThanOrEqual(400)
      // Zero reasons never draw a row: they are named in one All clear line.
      const zeroRows = await list
        .locator('[data-testid^="decision-count-"]')
        .evaluateAll((els) => els.filter((e) => e.textContent?.trim() === '0').length)
      expect(zeroRows).toBe(0)
    }
  })

  test('a bulk action in place, and the address keeps the reason', async ({ page }) => {
    await page.setViewportSize({ width: 1440, height: 900 })
    await page.goto('/assets')
    const created = await api(page, 'POST', '/api/v1/assets', {
      name: NAME,
      type: 'domain',
      criticality: 'none',
    })
    try {
      await page.goto('/assets/attention/context')
      const row = page.getByTestId('decision-reason-context')
      await expect(row).toHaveAttribute('aria-current', 'page')
      await expect(page.getByRole('heading', { name: 'Criticality not set' })).toBeVisible()

      // Reload keeps the reason; another reason opens beside the list and
      // Back returns to this one.
      await page.reload()
      await expect(page.getByTestId('decision-reason-context')).toHaveAttribute(
        'aria-current',
        'page'
      )
      const other = page
        .getByRole('navigation', { name: 'Reasons' })
        .locator('a[data-testid^="decision-reason-"]:not([aria-current])')
        .first()
      if (await other.count()) {
        await other.click()
        await expect(page).not.toHaveURL(/\/assets\/attention\/context/)
        await page.goBack()
        await expect(page).toHaveURL(/\/assets\/attention\/context/)
      }

      // Find the asset, select it and set its criticality from the bulk bar.
      // The search settles (debounced) before a row is picked: a new search
      // starts with nothing selected, so a row checked before it would be
      // cleared again.
      const searched = page.waitForResponse(
        (r) =>
          r.url().includes('/api/v1/assets?') &&
          new URL(r.url()).searchParams.get('q') === NAME &&
          new URL(r.url()).searchParams.get('per_page') !== '1'
      )
      await page.getByRole('searchbox', { name: /search assets/i }).fill(NAME)
      await searched
      const assetRow = page.getByRole('row').filter({ hasText: NAME })
      await expect(assetRow).toBeVisible({ timeout: 30_000 })
      await assetRow.getByRole('checkbox').check()
      await expect(page.getByRole('toolbar', { name: 'Actions for selected rows' })).toBeVisible()
      await page.getByRole('button', { name: 'Set criticality' }).click()
      const dialog = page.getByRole('dialog', { name: 'Set criticality' })
      await dialog.getByRole('combobox').click()
      await page.getByRole('option', { name: /^high$/i }).click()
      await dialog.getByRole('button', { name: /apply to 1 selected/i }).click()
      await expect(assetRow).toHaveCount(0, { timeout: 30_000 })
      // Still the same page and reason.
      await expect(page).toHaveURL(/\/assets\/attention\/context/)
      await expect(page.getByRole('navigation', { name: 'Reasons' })).toBeVisible()
    } finally {
      if (created.id) await api(page, 'DELETE', `/api/v1/assets/${created.id}`)
    }
  })
})

test.describe('Needs attention, phone', { tag: ['@assets', '@phone'] }, () => {
  test.use({ viewport: { width: 390, height: 844 }, isMobile: true, hasTouch: true })

  test('the list is the page; a reason opens as a full view with Back', async ({ page }) => {
    await page.goto('/assets/attention')
    const queue = page.getByTestId('attention-queue')
    await expect(queue).toHaveAttribute('data-layout', 'pushed')
    const list = page.getByRole('navigation', { name: 'Reasons' })
    await expect(list).toBeVisible()
    await expect(queue.locator('[data-slot="decision-queue-detail"]')).toHaveCount(0)
    const first = list.locator('a[data-testid^="decision-reason-"]').first()
    if ((await first.count()) === 0) return
    await first.click()
    await expect(page.getByRole('navigation', { name: 'Reasons' })).toHaveCount(0)
    await expect(queue.locator('[data-slot="decision-queue-detail"]')).toBeVisible()
    // No horizontal page scroll.
    const overflow = await page.evaluate(
      () => document.documentElement.scrollWidth - document.documentElement.clientWidth
    )
    expect(overflow).toBeLessThanOrEqual(1)
    await page.getByRole('link', { name: 'Needs attention' }).first().click()
    await expect(page).toHaveURL(/\/assets\/attention$/)
    await expect(page.getByRole('navigation', { name: 'Reasons' })).toBeVisible()
  })
})
