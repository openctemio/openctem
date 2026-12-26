import type { Page } from '@playwright/test'
import { test, expect } from '../fixtures/authenticated-page'

/**
 * AI work started in the browser: choose findings, give them to the AI, set the
 * limit on the screen that shows the estimate, start the trial
 * (server/docs/specs/ai-check-findings.md).
 *
 * The model is a stand-in that never answers: the organization's own provider at
 * a documentation address (RFC 5737), so nothing leaves the stack. What is
 * checked ends where the trial has started. The settings are put back after.
 */
async function send(page: Page, method: string, url: string, body?: unknown): Promise<number> {
  return page.evaluate(
    async ({ method, url, body }) => {
      const csrf = document.cookie.match(/(?:^|; )csrf_token=([^;]+)/)?.[1] ?? ''
      const res = await fetch(url, {
        method,
        credentials: 'same-origin',
        headers: { 'Content-Type': 'application/json', 'X-CSRF-Token': decodeURIComponent(csrf) },
        body: body === undefined ? undefined : JSON.stringify(body),
      })
      return res.status
    },
    { method, url, body }
  )
}

const settings = '/api/v1/organization/settings/ai'

test('give findings to the AI and start the trial', { tag: ['@findings'] }, async ({ page }) => {
  await page.goto('/findings')
  await page.waitForLoadState('networkidle')
  expect(
    await send(page, 'PUT', settings, {
      enabled: true,
      source: 'own',
      provider: 'openai_compatible',
      base_url: 'https://203.0.113.10/v1',
      model: 'e2e-stand-in',
    })
  ).toBe(200)

  let check = ''
  try {
    await page.goto('/findings')
    const rows = page.getByRole('row').filter({ hasText: 'E2E finding' })
    await expect(rows.nth(1)).toBeVisible({ timeout: 30_000 })
    for (const n of [0, 1]) {
      await rows
        .nth(n)
        .getByRole('checkbox', { name: /^select finding/i })
        .check()
    }
    const bar = page.getByRole('toolbar', { name: 'Actions for selected rows' })
    const direct = bar.getByRole('button', { name: 'Give to AI', exact: true })
    if (await direct.isVisible()) await direct.click()
    else {
      await bar.getByRole('button', { name: 'More actions' }).click()
      await page.getByRole('menuitem', { name: 'Give to AI', exact: true }).click()
    }
    await page.getByRole('dialog').getByRole('button', { name: 'Next: cost and trial' }).click()
    await expect(page).toHaveURL(/\/ai-work\/[0-9a-f-]+$/, { timeout: 15_000 })
    check = page.url().split('/').pop() ?? ''

    // The estimate, the limit with its suggestion, and the start.
    const limit = page.getByLabel('Stop when this many tokens are used')
    await expect(limit).toBeVisible({ timeout: 60_000 })
    await expect(limit).not.toHaveValue('0')
    const start = page.getByRole('button', { name: 'Try 50 findings first' })
    // The seeded findings carry no code and no proof.
    const askAll = page.getByRole('checkbox', {
      name: 'Also ask about findings without code or proof',
    })
    if (await start.isDisabled()) await askAll.check()
    await expect(start).toBeEnabled({ timeout: 60_000 })
    await start.click()

    await expect(start).toHaveCount(0, { timeout: 30_000 })
    await expect
      .poll(async () =>
        page.evaluate(async (id) => {
          const res = await fetch(`/api/v1/findings/ai-checks/${id}`, {
            credentials: 'same-origin',
          })
          return ((await res.json()) as { state?: string }).state
        }, check)
      )
      .toBe('trial')
  } finally {
    if (check) await send(page, 'POST', `/api/v1/findings/ai-checks/${check}/cancel`)
    await send(page, 'PUT', settings, { enabled: false, source: 'off' })
  }
})
