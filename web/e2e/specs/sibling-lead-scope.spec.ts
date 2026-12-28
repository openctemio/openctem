import { test, expect } from '@playwright/test'
import type { Page } from '@playwright/test'
import { loginAs } from '../helpers/auth'
import { getE2EConfig } from '../helpers/env'

/**
 * The number in a page's lead row (docs/ui-style-contract.md, "Pages hold
 * still") is the total of the list that this person can open, in their own data
 * scope. Signed in as a member: the count beside the list's name is the total
 * the list's own answer gave, and "without an owner" is the total of the list
 * of assets that have none. A number from any wider count would tell a member about
 * records they may not see.
 *
 * Needs a member: set E2E_LIMITED_EMAIL / E2E_LIMITED_PASSWORD, or it is skipped.
 */

const LISTS: { page: string; api: RegExp }[] = [
  { page: '/assets', api: /^\/api\/v1\/assets$/ },
  { page: '/assets/groups', api: /^\/api\/v1\/asset-groups$/ },
  { page: '/scans', api: /^\/api\/v1\/scans$/ },
  { page: '/scans/runs', api: /^\/api\/v1\/scan-runs$/ },
  { page: '/remediation/tasks', api: /^\/api\/v1\/remediation\/tasks$/ },
]

/** The total of the page's own list answer. */
async function listTotal(page: Page, path: string, api: RegExp) {
  const answer = page.waitForResponse(
    (r) => {
      const url = new URL(r.url())
      // The list itself, not a one-row read made for a count elsewhere.
      return (
        r.request().method() === 'GET' &&
        api.test(url.pathname) &&
        // The person's list, not the platform's own records read beside it.
        url.searchParams.get('origin') !== 'system' &&
        Number(url.searchParams.get('per_page') ?? '25') >= 10
      )
    },
    { timeout: 45_000 }
  )
  await page.goto(path)
  const response = await answer
  expect(response.status(), `${path}: this person may read the list`).toBe(200)
  return ((await response.json()) as { total: number }).total
}

/** The same, and the number the page's lead shows. */
async function leadAndList(page: Page, path: string, api: RegExp) {
  const total = await listTotal(page, path, api)
  const count = page.locator('main [data-slot="page-lead"] [data-slot="list-count"]')
  await expect(count).toHaveText(/\d/, { timeout: 30_000 })
  // The number drawn; the sentence for assistive technology repeats it.
  const drawn = await count.evaluate((el) => {
    const copy = el.cloneNode(true) as HTMLElement
    copy.querySelectorAll('.sr-only').forEach((said) => said.remove())
    return copy.textContent ?? ''
  })
  const shown = Number(drawn.replace(/\D/g, ''))
  return { total, shown }
}

test.describe('Lead figures of a member', { tag: ['@assets', '@scans'] }, () => {
  test('are the totals of the lists the member can open', async ({ page }, testInfo) => {
    test.setTimeout(180_000)
    const cfg = getE2EConfig()
    const email = process.env.E2E_LIMITED_EMAIL
    const password = process.env.E2E_LIMITED_PASSWORD
    test.skip(!cfg.ok || !email || !password, 'Set E2E_LIMITED_EMAIL / E2E_LIMITED_PASSWORD')
    if (!cfg.ok) return
    await loginAs(page, { ...cfg.config, userEmail: email!, userPassword: password! })

    const seen: Record<string, number> = {}
    for (const list of LISTS) {
      const { total, shown } = await leadAndList(page, list.page, list.api)
      expect.soft(shown, `${list.page}: the lead's count is the list's total`).toBe(total)
      seen[list.page] = shown
    }

    // "{n} without an owner" is the total of that reason's own list.
    await page.goto('/assets')
    const state = page.locator('main [data-slot="page-lead-state"]')
    await expect(state).toContainText('without an owner', { timeout: 30_000 })
    const noOwner = Number(((await state.textContent()) ?? '').replace(/\D/g, ''))
    // That page's own lead counts reasons, or says that nothing needs attention.
    const listed = await listTotal(page, '/assets/attention/no-owner', /^\/api\/v1\/assets$/)
    expect.soft(noOwner, 'without an owner: the total of its list').toBe(listed)
    seen['without an owner'] = noOwner
    await testInfo.attach('figures', {
      body: JSON.stringify(seen),
      contentType: 'application/json',
    })
  })
})
