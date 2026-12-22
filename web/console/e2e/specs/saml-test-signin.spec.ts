import http from 'node:http'
import type { AddressInfo } from 'node:net'
import { test, expect } from '@playwright/test'
import { STATE_FILE, ensureElevated } from '../helpers/session'

/**
 * The SAML test sign-in reaches the identity provider in a real browser. The
 * app's address is another origin than the console's, so this fails when the
 * console's policy (form-action) blocks the popup's post, which no unit test
 * sees. The identity provider here only records the visit: whether a response
 * passes is checked by the API's own tests.
 */

test.use({ storageState: STATE_FILE })

/** A public signing certificate; no key for it exists. */
const CERTIFICATE =
  'MIIDMTCCAhmgAwIBAgIUD/G3Wuj9H7mRaoR5J8M12vkbeBcwDQYJKoZIhvcNAQELBQAwKDEmMCQGA1UEAwwdY29uc2' +
  '9sZSBlMmUgaWRlbnRpdHkgcHJvdmlkZXIwHhcNMjYxMjIxMTkyMTU0WhcNNDYxMjE2MTkyMTU0WjAoMSYwJAYDVQQD' +
  'DB1jb25zb2xlIGUyZSBpZGVudGl0eSBwcm92aWRlcjCCASIwDQYJKoZIhvcNAQEBBQADggEPADCCAQoCggEBALHC5t' +
  '/u81fY2f7+gPmuG/eI4mzUOJenUZQVdlh9FSshUdpboq/o+54nigtmJI+u0EWUGJ/qUIJuO+TEMdSIOEJWus1CYG0n' +
  'FI8lIEckg/QRXjIW3eSvGADWla/lwwKXTR/BLV6mMLuC1/XtLdCitkS2eBPmWlkgofY5QHaPQ/7jVKH5e/VYvOiBd9' +
  '8x+uUZa5YRkHrAe1eCID/C7pURPeFmMI5kJ5LY5hES2pfRsvXNnNUMNbC61ySeCCqTNBC5jFE9LYz9XR1d7HoRXI9y' +
  'vJ7m4EX0I2BXfmilQ4J4+DIhQMjrpBb3nftRK2FDz+g8MV7Re7jltuIfmC1SZQod6B8CAwEAAaNTMFEwHQYDVR0OBB' +
  'YEFGEqhTjOlC/cKMo/w0Eu9vySKd8uMB8GA1UdIwQYMBaAFGEqhTjOlC/cKMo/w0Eu9vySKd8uMA8GA1UdEwEB/wQF' +
  'MAMBAf8wDQYJKoZIhvcNAQELBQADggEBAGLr/OHppe8Ms4bDg5PWgjfTB8v/NYk7gGcHcohQVXPzY7Voec1Tq9wD4Z' +
  'E5h0F1u/DLqfOrYXntrMlHixK9GBkW1Kt8Yw/Sz8Zxb6/RG8ZgfC/2v6NR3gmoGLWnWaLT6cntJDEkndH+rlR9ZT5+' +
  '3uhkht6vakeiIdPr4CTL6K1ZrDVqaOJeZTH/96CFa7ctthXNMfoqt/1rJYLaJr4QhIg2XEbX8VlAZB8+gSSwQqpzKK' +
  'd6TOI3s00NhSkWtBLzQTanVtSDvQP56DKh8bhm5GfkUnfuMaEJVkFJwMCwcdimEaB+z0sLh1yIIXYuT/PSQE3Hk2zU' +
  '22t3Lro+j4gfDSM='

let idp: http.Server
let base = ''

test.beforeAll(async () => {
  idp = http.createServer((_req, res) => {
    res.setHeader('Content-Type', 'text/html')
    res.end('<!DOCTYPE html><title>Identity provider</title><p>Sign in here</p>')
  })
  await new Promise<void>((resolve) => idp.listen(0, '127.0.0.1', resolve))
  base = `http://127.0.0.1:${(idp.address() as AddressInfo).port}`
})
test.afterAll(() => {
  idp.close()
})

test('the test sign-in opens the identity provider, cut off from the console', async ({
  browser,
}) => {
  await ensureElevated(browser)
  // A new context: the elevated session was saved after this test's own began.
  const context = await browser.newContext({ storageState: STATE_FILE })
  const page = await context.newPage()
  const addresses: string[] = []
  const posted: string[] = []
  context.on('request', (r) => {
    if (!r.isNavigationRequest()) return
    addresses.push(r.url())
    if (r.method() === 'POST' && /\/auth\/saml\/[^/]+\/test$/.test(r.url())) {
      posted.push(r.postData() ?? '')
    }
  })
  let token = ''
  page.on('response', async (res) => {
    if (/\/sso\/saml-tests$/.test(res.url()) && res.ok()) {
      token = ((await res.json()) as { token: string }).token
    }
  })

  await page.goto('/')
  const id = await page.evaluate(async () => {
    const res = await fetch('/api/v1/admin/tenants?per_page=1', { credentials: 'same-origin' })
    return ((await res.json()) as { data: { id: string }[] }).data[0]?.id ?? ''
  })
  expect(id, 'the stack has an organization').not.toBe('')
  await page.goto(`/organizations/${id}?tab=sso`)
  await page
    .getByTestId('sso-method-picker')
    .getByRole('radio', { name: /Other SAML/ })
    .check()
  const steps = page.getByTestId('sso-setup-steps')
  await expect(steps.getByText('/api/v1/auth/saml/').first()).toBeVisible()
  await steps.getByRole('button', { name: 'Enter details by hand' }).click()
  await steps.locator('#idp_entity_id').fill(`${base}/metadata`)
  await steps.locator('#idp_sso_url').fill(`${base}/sso`)
  await steps
    .locator('#idp_certificate')
    .fill(`-----BEGIN CERTIFICATE-----\n${CERTIFICATE}\n-----END CERTIFICATE-----`)

  const run = steps.getByRole('button', { name: 'Test sign-in' })
  await expect(run).toBeEnabled()

  // A blocked pop-up is said, not swallowed. window.open answers null then.
  await page.evaluate(() => {
    const w = window as unknown as { realOpen: typeof window.open }
    w.realOpen = window.open
    window.open = () => null
  })
  await run.click()
  await expect(page.getByText('Allow pop-ups for this page and test again.')).toBeVisible()
  await expect(run).toBeEnabled()
  await page.evaluate(() => {
    window.open = (window as unknown as { realOpen: typeof window.open }).realOpen
  })

  const [popup] = await Promise.all([page.waitForEvent('popup'), run.click()])
  await popup.waitForURL((u) => u.origin === base && u.searchParams.has('SAMLRequest'))
  await expect(popup.getByText('Sign in here')).toBeVisible()
  expect(await popup.evaluate(() => window.opener)).toBeNull()
  expect(await popup.evaluate(() => document.referrer)).toBe('')

  // The first page of the pop-up has the only policy that lets a form leave.
  const first = await context.request.get('/saml-test-window')
  expect(first.headers()['content-security-policy']).toBe(
    "default-src 'none'; form-action https: http:; base-uri 'none'; frame-ancestors 'none'"
  )
  expect(first.headers()['referrer-policy']).toBe('no-referrer')
  expect(first.headers()['x-content-type-options']).toBe('nosniff')
  expect(first.headers()['cache-control']).toContain('no-store')
  const other = await context.request.get('/organizations')
  expect(other.headers()['content-security-policy']).toContain("form-action 'self'")

  expect(token).not.toBe('')
  // The token was posted to the app, and no address the browser went to has it.
  expect(posted).toEqual([`token=${token}`])
  expect(addresses.join('\n')).not.toContain(token)

  const cdp = await context.newCDPSession(popup)
  const { entries } = await cdp.send('Page.getNavigationHistory')
  expect(entries.map((e) => e.url).join('\n')).not.toContain(token)

  await steps.getByRole('button', { name: 'Cancel' }).click()
  await expect(run).toBeEnabled()
  await context.close()
})
