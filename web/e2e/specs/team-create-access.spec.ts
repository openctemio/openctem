import type { Page, Route } from '@playwright/test'
import { test, expect } from '../fixtures/authenticated-page'

/**
 * A team and its access are created in one request. The recent confirmation is
 * asked before anything exists, over the form, which keeps what was chosen.
 * The API answers are stubbed: nothing is written, and no account needs a
 * second factor.
 */

async function stubCreate(page: Page) {
  const sent: { method: string; path: string; body: string }[] = []
  const record = (route: Route) => {
    const request = route.request()
    sent.push({
      method: request.method(),
      path: new URL(request.url()).pathname,
      body: request.postData() ?? '',
    })
  }
  let confirmed = false
  await page.route(/\/api\/v1\/groups(\/[^/?]+\/access)?\/?$/, async (route) => {
    if (route.request().method() === 'GET') return route.continue()
    record(route)
    if (!confirmed) {
      return route.fulfill({
        status: 403,
        json: { code: 'STEP_UP_REQUIRED', message: 'confirm' },
      })
    }
    return route.fulfill({
      status: 201,
      json: { id: '00000000-0000-0000-0000-000000000001', name: 'stub' },
    })
  })
  await page.route('**/api/v1/auth/step-up', async (route) => {
    if (route.request().method() !== 'GET') confirmed = true
    await route.fulfill({
      json: route.request().method() === 'GET' ? { method: 'totp', window_seconds: 600 } : {},
    })
  })
  return sent
}

async function submitTeamWithAccess(page: Page, name: string) {
  await page.goto('/settings/teams')
  await page
    .getByRole('button', { name: /create team/i })
    .first()
    .click()
  const form = page.getByRole('dialog', { name: 'Create team' })
  await form.getByLabel('Team name').fill(name)
  // The presets are optional and folded until asked for.
  await form.locator('summary', { hasText: 'Let the team do more' }).click()
  await form.getByRole('checkbox').first().click()
  await form.getByRole('button', { name: 'Create team' }).click()
  return form
}

test.describe('Creating a team with access', { tag: ['@settings'] }, () => {
  for (const viewport of [
    { width: 1440, height: 900 },
    { width: 390, height: 844 },
  ]) {
    test(`asks for the code first, then creates in one request (${viewport.width})`, async ({
      page,
    }) => {
      await page.setViewportSize(viewport)
      const sent = await stubCreate(page)
      const form = await submitTeamWithAccess(page, 'Access team')

      const code = page.getByRole('dialog', { name: 'Confirm it is you' }).getByRole('textbox')
      await expect(code).toBeFocused({ timeout: 20_000 })
      await code.click()
      await page.keyboard.type('123456')

      await expect(form).toBeHidden()
      await expect(page.getByRole('dialog')).toHaveCount(0)
      expect(sent.map((r) => `${r.method} ${r.path}`)).toEqual([
        'POST /api/v1/groups',
        'POST /api/v1/groups',
      ])
      expect(JSON.parse(sent[1].body).access.presets).toHaveLength(1)
    })
  }

  test('a cancelled code leaves the form as it was and creates nothing', async ({ page }) => {
    const sent = await stubCreate(page)
    const form = await submitTeamWithAccess(page, 'Cancelled team')

    const confirm = page.getByRole('dialog', { name: 'Confirm it is you' })
    await confirm.getByRole('button', { name: 'Cancel' }).click()

    await expect(confirm).toBeHidden()
    await expect(form.getByLabel('Team name')).toHaveValue('Cancelled team')
    await expect(form.getByRole('checkbox').first()).toBeChecked()
    await expect(form.getByRole('button', { name: 'Create team' })).toBeEnabled()
    expect(sent).toHaveLength(1)
  })
})
