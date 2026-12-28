import type { Page } from '@playwright/test'
import { test, expect } from '../fixtures/authenticated-page'

/**
 * Findings views: the list's title is the button that changes the view. The
 * panel lists the built-in views with their counts, then the person's own and
 * the shared ones; on a phone it is a sheet. The sidebar no longer lists them,
 * and links and pins made before still open the right view.
 */

const VIEWS = [
  ['active', 'Active'],
  ['needs_triage', 'Needs triage'],
  ['my_queue', 'My queue'],
  ['sla_breached', 'SLA breached'],
  ['accepted_expiring', 'Accepted, expiring soon'],
  ['closed', 'Closed'],
] as const

async function send(page: Page, method: string, path: string, body: unknown) {
  return page.evaluate(
    async ([m, p, b]) => {
      const csrf = document.cookie.match(/(?:^|; )csrf_token=([^;]+)/)?.[1] ?? ''
      const r = await fetch(p, {
        method: m,
        headers: { 'Content-Type': 'application/json', 'X-CSRF-Token': decodeURIComponent(csrf) },
        body: b,
      })
      const text = await r.text()
      return { status: r.status, json: text ? JSON.parse(text) : null }
    },
    [method, path, JSON.stringify(body)] as const
  )
}

async function openList(page: Page, search = '') {
  await page.goto(`/findings${search}`)
  await expect(page.getByTestId('findings-view-title')).not.toHaveText(/Loading/, {
    timeout: 30_000,
  })
}

const title = (page: Page) => page.getByTestId('view-picker')
const panel = (page: Page) => page.getByRole('dialog', { name: 'Findings views' })

test.describe('Findings views', { tag: ['@findings'] }, () => {
  test('the title lists the views, and choosing one opens it', async ({ page }) => {
    await page.setViewportSize({ width: 1440, height: 900 })
    await openList(page)
    await expect(title(page)).toHaveText('Active')
    await expect(page.getByRole('list', { name: /findings views/i })).toHaveCount(0)
    await title(page).click()
    for (const [, name] of VIEWS)
      await expect(panel(page).getByRole('link', { name: new RegExp(`^${name}`) })).toBeVisible()
    // Requests waiting for approval are a page of their own.
    await expect(panel(page).getByRole('link', { name: /^Pending approval/ })).toHaveCount(0)
    await panel(page)
      .getByRole('link', { name: /^Needs triage/ })
      .click()
    await expect(page).toHaveURL(/status=new/)
    await expect(title(page)).toHaveText('Needs triage')
    await expect(panel(page)).toHaveCount(0)
  })

  test('works with the keyboard, and closing gives the focus back to the title', async ({
    page,
  }) => {
    await page.setViewportSize({ width: 1440, height: 900 })
    await openList(page)
    await title(page).focus()
    await page.keyboard.press('Enter')
    await expect(panel(page).getByRole('link', { name: /^Active/ })).toBeFocused()
    await page.keyboard.press('ArrowRight')
    const pin = panel(page).getByRole('button', { name: /(Pin Active to the top|Unpin Active)/ })
    await expect(pin).toBeFocused()
    await expect(pin).toHaveCSS('opacity', '1')
    await page.keyboard.press('Escape')
    await expect(panel(page)).toHaveCount(0)
    await expect(title(page)).toBeFocused()
    await page.keyboard.press('Enter')
    await page.keyboard.press('ArrowDown')
    await page.keyboard.press('Enter')
    await expect(page).toHaveURL(/status=new/)
    await expect(title(page)).toHaveText('Needs triage')
    await expect(title(page)).toBeFocused()
  })

  test('a view of your own: a long name wraps, Delete asks first', async ({ page }) => {
    const name = `High findings on the payment gateways to handle before the quarterly review ${Date.now()}`
    await page.setViewportSize({ width: 1440, height: 900 })
    await openList(page)
    const made = await send(page, 'POST', '/api/v1/views', {
      page: 'findings',
      name,
      query: 'severity=high',
    })
    expect(made.status).toBe(201)
    await openList(page)
    await title(page).click()
    const row = panel(page).getByRole('button', { name, exact: true })
    await row.scrollIntoViewIfNeeded()
    const text = row.getByText(name)
    expect(await text.evaluate((el) => el.scrollWidth - el.clientWidth)).toBeLessThanOrEqual(0)
    expect((await text.boundingBox())!.height).toBeGreaterThan(30)
    await panel(page)
      .getByRole('button', { name: `Delete view ${name}` })
      .press('Enter')
    const ask = page.getByRole('alertdialog')
    await expect(ask).toBeVisible()
    await ask.getByRole('button', { name: 'Cancel' }).click()
    await expect(title(page)).toBeFocused()
    await title(page).click()
    await panel(page)
      .getByRole('button', { name: `Delete view ${name}` })
      .press('Enter')
    await ask.getByRole('button', { name: 'Delete' }).click()
    await expect(ask).toHaveCount(0)
    await title(page).click()
    await expect(row).toHaveCount(0)
  })

  test('a pin made before still opens its view', async ({ page }) => {
    await page.setViewportSize({ width: 1440, height: 900 })
    await openList(page)
    const before = await page.evaluate(async () => (await fetch('/api/v1/me/pins')).json())
    try {
      for (const [ref, name] of [...VIEWS, ['pending_approval', 'Pending approval'] as const]) {
        const put = await send(page, 'PUT', '/api/v1/me/pins', {
          pins: [{ kind: 'quick_view', ref }],
        })
        expect(put.status).toBe(200)
        await page.goto('/findings/approvals')
        await page.locator('[data-slot="nav-pinned-item"] a').click()
        if (ref === 'pending_approval') await expect(page).toHaveURL(/\/findings\/approvals$/)
        else await expect(title(page)).toHaveText(name, { timeout: 30_000 })
      }
    } finally {
      await send(page, 'PUT', '/api/v1/me/pins', {
        pins: (before.data as Array<{ kind: string; ref: string }>).map(({ kind, ref }) => ({
          kind,
          ref,
        })),
      })
    }
  })

  for (const width of [1440, 390]) {
    test(`the chips start on the table's edge at ${width}`, async ({ page }) => {
      await page.setViewportSize({ width, height: 900 })
      await openList(page, '?severity=high&state=open')
      const chip = page.getByTestId('findings-filter-bar').getByTestId('filter-chip').first()
      await expect(chip).toBeVisible()
      const x = await chip.evaluate((el) => el.getBoundingClientRect().left)
      const edge = await page
        .locator('main [data-slot="list-toolbar-region"]')
        .first()
        .evaluate((el) => el.getBoundingClientRect().left)
      expect(Math.abs(x - edge)).toBeLessThanOrEqual(1)
    })
  }

  test('"Set by the view" is whole in both languages', async ({ page, baseURL }) => {
    await page.setViewportSize({ width: 1440, height: 900 })
    await openList(page)
    const made = await send(page, 'POST', '/api/v1/views', {
      page: 'findings',
      name: `State and practice ${Date.now()}`,
      query: 'state=open&practice=secrets',
    })
    expect(made.status).toBe(201)
    const id = made.json.id as string
    try {
      for (const [locale, words] of [
        ['en', 'Set by the view'],
        ['vi', 'Theo chế độ xem'],
      ] as const) {
        await page.context().addCookies([{ name: 'locale', value: locale, url: baseURL! }])
        await page.goto(`/findings?view=${id}`)
        const values = page.locator('main [data-slot="filter-select-value"]', { hasText: words })
        await expect(values.first()).toBeVisible({ timeout: 30_000 })
        for (const v of await values.all())
          expect(await v.evaluate((el) => el.scrollWidth - el.clientWidth)).toBeLessThanOrEqual(0)
      }
    } finally {
      await send(page, 'DELETE', `/api/v1/views/${id}`, undefined)
    }
  })

  test('is a sheet on a phone, its rows easy to touch', async ({ page }) => {
    await page.setViewportSize({ width: 390, height: 844 })
    await openList(page)
    await title(page).click()
    const row = panel(page).getByRole('link', { name: /^Closed/ })
    await expect(row).toBeVisible()
    expect((await row.boundingBox())!.height).toBeGreaterThanOrEqual(48)
    await row.click()
    await expect(page).toHaveURL(/state=closed/)
    await expect(title(page)).toHaveText('Closed')
  })

  test('the list has no metric strip and no state tabs', async ({ page }) => {
    await openList(page)
    await expect(page.getByRole('radiogroup')).toHaveCount(0)
    await expect(page.getByText('Critical open')).toHaveCount(0)
  })

  test('other pages do not request the counts', async ({ page }) => {
    const counted: string[] = []
    page.on('request', (r) => {
      if (r.url().includes('/api/v1/findings/quick-views')) counted.push(r.url())
    })
    await page.goto('/')
    await page.waitForLoadState('networkidle')
    expect(counted).toEqual([])
  })
})
