import { test, expect } from '@playwright/test'
import { STATE_FILE, ensureElevated } from '../helpers/session'

/**
 * The test sign-in of an OpenID Connect provider leaves the console with the
 * one-time token in a form post to the app, which is another origin: a policy
 * that blocks the post (form-action) shows only in a real browser. The test ends
 * at the request to the provider; the API's own tests cover its answer.
 */

test.use({
  storageState: STATE_FILE,
  // The request to the provider is what counts; it never leaves the machine.
  launchOptions: { args: ['--host-resolver-rules=MAP *.okta.com ~NOTFOUND'] },
})

test('the test sign-in posts its token to the app, cut off from the console', async ({
  browser,
}) => {
  await ensureElevated(browser)
  const context = await browser.newContext({ storageState: STATE_FILE })
  const page = await context.newPage()
  const posted: { url: string; body: string }[] = []
  const addresses: string[] = []
  context.on('request', (r) => {
    if (r.isNavigationRequest()) addresses.push(r.url())
  })
  context.on('request', (r) => {
    if (r.method() === 'POST' && r.url().includes('/api/v1/auth/sso-test/')) {
      posted.push({ url: r.url(), body: r.postData() ?? '' })
    }
  })

  await page.goto('/')
  const id = await page.evaluate(async () => {
    const res = await fetch('/api/v1/admin/tenants?per_page=1', { credentials: 'same-origin' })
    return ((await res.json()) as { data: { id: string }[] }).data[0]?.id ?? ''
  })
  expect(id, 'the stack has an organization').not.toBe('')
  await page.goto(`/organizations/${id}?tab=sso&idp=oidc`)
  const steps = page.getByTestId('sso-setup-steps')
  await steps.getByRole('button', { name: /^Okta/ }).click()

  const run = steps.getByRole('button', { name: 'Test sign-in' })
  await expect(run).toBeDisabled()
  await steps.getByPlaceholder('https://dev-123456.okta.com').fill('https://example.okta.com')
  await steps.getByPlaceholder('Application (client) ID').fill('client')
  await steps.getByPlaceholder('Client secret value').fill('typed-secret')
  await expect(run).toBeEnabled()

  // The pop-up can reach the provider before the console's answer is read here:
  // wait for that answer too.
  const [request, answer] = await Promise.all([
    context.waitForEvent('request', (r) => new URL(r.url()).hostname === 'example.okta.com'),
    page.waitForResponse((res) => /\/sso\/identity-provider-tests$/.test(res.url()) && res.ok()),
    run.click(),
  ])
  const started = (await answer.json()) as { url: string; token: string }
  // The provider is reached by the redirect of that post, not by the console.
  expect(request.redirectedFrom()?.url()).toBe(started.url)
  const asked = new URL(request.url())
  expect(asked.searchParams.get('redirect_uri')).toMatch(/\/auth\/sso\/callback\/okta$/)
  expect(asked.searchParams.get('code_challenge_method')).toBe('S256')
  expect(started.token).not.toBe('')
  expect(posted).toEqual([{ url: started.url, body: `token=${started.token}` }])
  expect(new URL(started.url).pathname).toBe('/api/v1/auth/sso-test/okta')
  // Neither the token nor the secret is in an address the browser went to.
  expect(addresses.join('\n')).not.toContain(started.token)
  expect(addresses.join('\n')).not.toContain('typed-secret')

  await steps.getByRole('button', { name: 'Cancel' }).click()
  await expect(run).toBeEnabled()
  await context.close()
})
