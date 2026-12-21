import { test, expect, type Page } from '@playwright/test'
import { STATE_FILE, ensureElevated } from '../helpers/session'

/**
 * The guided single sign-on setup of an organization (Organizations > the
 * organization > Single sign-on): a read-only session sees the steps with
 * saved values as text and, in place of each action, who can do it; an
 * elevated session gets the actions. Nothing is written: the checks stop
 * before any audited change.
 */

test.use({ storageState: STATE_FILE })

async function session(page: Page) {
  return page.evaluate(async () => {
    const res = await fetch('/api/v1/admin/auth/validate', { credentials: 'same-origin' })
    return (await res.json()) as { csrf_token?: string; elevated_as?: string }
  })
}

async function firstOrganization(page: Page): Promise<string> {
  const id = await page.evaluate(async () => {
    const res = await fetch('/api/v1/admin/tenants?per_page=1', { credentials: 'same-origin' })
    const body = (await res.json()) as { data?: { id: string }[] }
    return body.data?.[0]?.id ?? ''
  })
  expect(id, 'the stack has an organization').not.toBe('')
  return id
}

const STEP_TITLES = [
  'Add OpenCTEM to Microsoft Entra ID',
  "Paste Entra's metadata URL",
  'Test sign-in',
  'Turn on',
  'Verify the email domain',
  'Require single sign-on',
]

test.describe.serial('organization single sign-on setup', () => {
  test('read-only: the same steps, values as text, who can act', async ({ page }) => {
    await page.goto('/')
    const s = await session(page)
    if (s.elevated_as) {
      await page.evaluate(async (csrf) => {
        await fetch('/api/v1/admin/auth/elevate', {
          method: 'DELETE',
          credentials: 'same-origin',
          headers: { 'X-CSRF-Token': csrf ?? '' },
        })
      }, s.csrf_token)
    }
    const id = await firstOrganization(page)
    await page.goto(`/organizations/${id}?tab=sso`)

    const picker = page.getByTestId('sso-method-picker')
    await expect(picker.getByRole('radio')).toHaveCount(5)
    await picker.getByRole('radio', { name: /Microsoft Entra ID/ }).check()
    await expect(page).toHaveURL(/idp=entra/)

    const steps = page.getByTestId('sso-setup-steps')
    await expect(steps.getByRole('heading', { level: 3 })).toHaveText(STEP_TITLES)
    await expect(steps.getByTestId('step-needs-role').first()).toBeVisible()
    await expect(steps.locator('#idp_entity_id')).toHaveCount(0)
    await expect(steps.getByRole('button', { name: 'Test sign-in' })).toHaveCount(0)
    await expect(steps.getByRole('button', { name: 'Turn on' })).toHaveCount(0)
  })

  test('elevated: the actions are there', async ({ page, browser }) => {
    await ensureElevated(browser)
    await page.goto('/')
    const id = await firstOrganization(page)
    await page.goto(`/organizations/${id}?tab=sso&idp=entra`)

    const steps = page.getByTestId('sso-setup-steps')
    await expect(steps.getByRole('heading', { level: 3 })).toHaveText(STEP_TITLES)
    await expect(steps.getByTestId('step-needs-role')).toHaveCount(0)
    await expect(steps.getByRole('button', { name: 'Test sign-in' }).first()).toBeVisible()
    await expect(steps.getByRole('button', { name: 'Enter details by hand' })).toBeVisible()
    await expect(steps.locator('#idp_entity_id')).toHaveCount(0)
  })
})
