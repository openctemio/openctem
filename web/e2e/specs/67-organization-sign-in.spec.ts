import { createCipheriv, randomBytes } from 'node:crypto'
import { expect, test, type BrowserContext, type Page } from '@playwright/test'
import {
  enrollFactor,
  invite,
  type JourneyEnv,
  journeyEnv,
  lit,
  ownerSession,
  register,
  setRules,
  sql,
  totp,
} from '../helpers/journeys'

/**
 * @auth A sign-in through the organization's own identity provider ends in that
 * organization, on a page that works.
 *
 * Regression this guards: the callback left a session without an organization
 * and marked the organization as open, so the app skipped /auth/continue (which
 * opens it). The page stayed on "Loading...", or the account page came up and
 * its "Open" did nothing. No test went through the callback, so none saw it.
 *
 * Needs the stack with the Google stand-in (e2e/ci/fake-google.compose.yml):
 * it answers as Google Workspace for an organization here. The browser side of
 * the provider is answered by the test; no request leaves the stack.
 */

const PROVIDER = 'Journey directory'
const CLIENT_ID = 'e2e-google-client'

test.describe('organization sign-in', { tag: ['@auth'] }, () => {
  const j = journeyEnv()
  test.skip(
    !process.env.E2E_FAKE_GOOGLE || !process.env.APP_ENCRYPTION_KEY || !j.ok,
    'needs the Google stand-in (E2E_FAKE_GOOGLE) and the stack secrets'
  )
  // The later cases sign in with the account the first one created.
  test.describe.configure({ mode: 'serial' })

  const env = (j.ok ? j.env : {}) as JourneyEnv
  const domain = `d${randomBytes(4).toString('hex')}.example.com`
  const email = `person@${domain}`

  /** As the API stores a client secret (server/pkg/crypto): nonce, ciphertext, tag. */
  function encrypted(value: string): string {
    const nonce = randomBytes(12)
    const c = createCipheriv(
      'aes-256-gcm',
      Buffer.from(process.env.APP_ENCRYPTION_KEY!, 'hex'),
      nonce
    )
    return Buffer.concat([nonce, c.update(value, 'utf8'), c.final(), c.getAuthTag()]).toString(
      'base64'
    )
  }

  test.beforeAll(() => {
    setRules(env, {})
    sql(
      env,
      `INSERT INTO verified_domains (id, tenant_id, domain, verification_token, status, verified_at, purpose)
         SELECT gen_random_uuid(), id, ${lit(domain)}, 'e2e', 'verified', now(), 'sso'
           FROM tenants WHERE slug = ${lit(env.slug)};
       INSERT INTO tenant_identity_providers
              (tenant_id, provider, display_name, client_id, client_secret_encrypted, scopes, auto_provision, default_role)
         SELECT id, 'google_workspace', ${lit(PROVIDER)}, ${lit(CLIENT_ID)}, ${lit(encrypted('not-a-real-secret'))},
                ARRAY['openid','email','profile'], true, 'viewer'
           FROM tenants WHERE slug = ${lit(env.slug)}`
    )
  })

  test.afterAll(() => {
    // The sign-in journeys spec uses the same organization, without a provider.
    setRules(env, {})
    sql(
      env,
      `DELETE FROM tenant_identity_providers WHERE display_name = ${lit(PROVIDER)};
       DELETE FROM verified_domains WHERE domain = ${lit(domain)}`
    )
  })

  /** Answers the provider's sign-in page as this person. */
  async function providerAnswers(page: Page, who = email, amr?: string[]) {
    await page.route('https://accounts.google.com/**', async (route) => {
      const asked = new URL(route.request().url()).searchParams
      const identity = {
        sub: `sub-${who}`,
        email: who,
        name: 'Journey Person',
        hd: domain,
        nonce: asked.get('nonce') ?? '',
        amr,
      }
      const back = new URL(asked.get('redirect_uri')!)
      back.searchParams.set('code', Buffer.from(JSON.stringify(identity)).toString('base64url'))
      back.searchParams.set('state', asked.get('state')!)
      await route.fulfill({ status: 302, headers: { location: back.toString() } })
    })
  }

  async function signIn(page: Page, query = '', who = email, amr?: string[]) {
    await providerAnswers(page, who, amr)
    await page.goto(`/login?org=${env.slug}${query}`)
    // Interactive once its requests settle: an earlier click is lost.
    await page.waitForLoadState('networkidle')
    // The button names the provider's maker, never the name typed for it.
    await expect(page.getByText(PROVIDER)).toHaveCount(0)
    await page.getByRole('button', { name: 'Continue with Google' }).click()
  }

  async function openOrganization(context: BrowserContext): Promise<string | undefined> {
    const cookie = (await context.cookies()).find((c) => c.name === 'app_tenant')
    if (!cookie) return undefined
    try {
      return (JSON.parse(decodeURIComponent(cookie.value)) as { slug?: string }).slug
    } catch {
      return `not readable: ${cookie.value}`
    }
  }

  /** The browser's own session reads the organization's data. */
  async function expectAdmitted(page: Page) {
    const answer = await page.request.get('/api/v1/findings?per_page=1')
    expect(answer.status(), await answer.text()).toBe(200)
  }

  /** The findings list is on screen and the session reads the organization's data. */
  async function expectWorkingFindings(page: Page) {
    await page.waitForURL((u) => u.pathname === '/findings', { timeout: 30_000 })
    await expectAdmitted(page)
    await expect(page.getByRole('heading', { name: 'Findings', level: 1 })).toBeVisible({
      timeout: 30_000,
    })
    expect(await openOrganization(page.context())).toBe(env.slug)
  }

  test('a first sign-in opens the organization, and its pages work', async ({ page }) => {
    await signIn(page)
    await page.waitForURL((u) => u.pathname === '/', { timeout: 30_000 })
    await expectAdmitted(page)
    await expect(page.getByRole('heading', { level: 1 }).first()).toBeVisible({ timeout: 30_000 })
    expect(await openOrganization(page.context())).toBe(env.slug)
    await page.goto('/findings')
    await expectWorkingFindings(page)
  })

  test('a later sign-in comes back to the page asked for', async ({ page }) => {
    await signIn(page, '&redirect=%2Ffindings')
    await expectWorkingFindings(page)
  })

  test('a connection that cannot be used gets one answer through the web', async ({ page }) => {
    const mine = `provider = 'google_workspace' AND display_name = ${lit(PROVIDER)}`
    const off = `UPDATE tenant_identity_providers SET is_active = false WHERE ${mine}`
    // Never configured: the organization's only connection is another provider's.
    const other = `UPDATE tenant_identity_providers SET provider = 'okta' WHERE ${mine}`
    const restore = `UPDATE tenant_identity_providers SET provider = 'google_workspace', is_active = true
                      WHERE display_name = ${lit(PROVIDER)}`
    const start = async (org: string) => {
      const query = new URLSearchParams({
        org,
        redirect_uri: `${env.baseURL}/auth/sso/callback/google_workspace`,
      })
      const answer = await page.request.get(
        `/api/v1/auth/sso/google_workspace/authorize?${query.toString()}`
      )
      const { request_id: _id, ...body } = (await answer.json()) as Record<string, unknown>
      const headers = Object.keys(answer.headers()).sort()
      return { status: answer.status(), body, headers }
    }
    const callback = async (change: string) => {
      sql(env, restore)
      await page.context().clearCookies()
      await page.unrouteAll()
      await providerAnswers(page)
      await page.goto(`/login?org=${env.slug}`)
      await page.waitForLoadState('networkidle')
      const asked = page.waitForRequest('https://accounts.google.com/**')
      await page.route('https://accounts.google.com/**', async (route) => {
        sql(env, change)
        await route.fallback()
      })
      await page.getByRole('button', { name: 'Continue with Google' }).click()
      await asked
      await page.waitForURL((u) => u.pathname === '/login' && u.searchParams.has('error'), {
        timeout: 30_000,
      })
      return new URL(page.url()).search
    }

    try {
      expect((await start(env.slug)).status).toBe(200)
      const unknown = await start('no-such-organization')
      expect(unknown).toMatchObject({ status: 404, body: { code: 'SSO_NOT_CONFIGURED' } })
      sql(env, off)
      expect(await start(env.slug)).toEqual(unknown)
      sql(env, restore)
      sql(env, other)
      expect(await start(env.slug)).toEqual(unknown)

      expect(await callback(off)).toBe(await callback(other))
    } finally {
      sql(env, restore)
    }
  })

  test('an organization left open by an earlier session does not stay', async ({
    page,
    context,
  }) => {
    const { hostname } = new URL(env.baseURL)
    for (const value of ['an-older-one', encodeURIComponent('{"id":"x","slug":"an-older-one"}')]) {
      await context.clearCookies()
      await context.addCookies([
        { name: 'app_tenant', value, domain: hostname, path: '/', sameSite: 'Lax' },
      ])
      await signIn(page, '&redirect=%2Ffindings')
      await expectWorkingFindings(page)
    }
  })

  test('a browser left without an organization by v0.37.0 frees itself', async ({
    page,
    context,
  }) => {
    await signIn(page)
    await page.waitForURL((u) => u.pathname === '/', { timeout: 30_000 })
    // The cookies v0.37.0 left: the callback's token, which names no
    // organization, and the organization's bare name.
    const cookie = async (name: string) =>
      (await context.cookies()).find((c) => c.name === name)!.value
    const account = await page.request.post('/api/v1/auth/account-token', {
      headers: { Origin: new URL(env.baseURL).origin, 'X-CSRF-Token': await cookie('csrf_token') },
      data: { refresh_token: await cookie('refresh_token') },
    })
    expect(account.status(), await account.text()).toBe(200)
    const token = (await account.json()) as { access_token: string; refresh_token?: string }
    const { hostname } = new URL(env.baseURL)
    const base = { domain: hostname, path: '/', sameSite: 'Lax' as const }
    const refresh = token.refresh_token ?? (await cookie('refresh_token'))
    await context.clearCookies()
    await context.addCookies([
      { ...base, httpOnly: true, name: 'auth_token', value: token.access_token },
      { ...base, httpOnly: true, name: 'refresh_token', value: refresh },
      { ...base, name: 'app_tenant', value: env.slug },
    ])
    let landings = 0
    page.on('request', (r) => {
      if (new URL(r.url()).pathname === '/auth/continue') landings += 1
    })
    await page.goto('/findings')
    await expectWorkingFindings(page)
    expect(landings).toBe(1)
  })

  test('signing in again to confirm an action comes back to the page', async ({ page }) => {
    await signIn(page, '&redirect=%2Ffindings')
    await expectWorkingFindings(page)
    await signIn(page, '&reauth=1&redirect=%2Ffindings')
    await expectWorkingFindings(page)
  })

  test('a person of several organizations opens the one they signed in to', async ({ page }) => {
    sql(
      env,
      `INSERT INTO tenant_members (user_id, tenant_id, role)
         SELECT u.id, t.id, 'viewer' FROM users u, tenants t
          WHERE u.email = ${lit(email)} AND t.slug = ${lit(env.homeSlug)}`
    )
    await signIn(page, '&redirect=%2Ffindings')
    await expectWorkingFindings(page)

    // A link cannot choose the organization: the picker asks, as without one.
    await page.goto(`/auth/continue?org=${env.slug}&next=%2Ffindings`)
    await page.waitForURL((u) => u.pathname === '/select-tenant', { timeout: 30_000 })
    expect(await openOrganization(page.context())).toBeUndefined()
  })

  // The provider says nothing about a second factor (no `amr`), and the
  // organization asks this member for one: a personal address.
  function personal(who: string) {
    sql(
      env,
      `UPDATE tenants SET settings = jsonb_set(settings, '{security,personal_accounts}', '"allowed_with_mfa"')
        WHERE slug = ${lit(env.slug)};
       UPDATE tenant_members SET kind = 'external', home_domain = 'gmail.com', expires_at = now() + interval '1 day'
        WHERE user_id = (SELECT id FROM users WHERE email = ${lit(who)})
          AND tenant_id = (SELECT id FROM tenants WHERE slug = ${lit(env.slug)})`
    )
  }

  test('waiting for a code costs no test time', async () => {
    // Shorter than the wait for the next code window in most of its 30 seconds.
    test.setTimeout(10_000)
    const secret = 'JBSWY3DPEHPK3PXP'
    const first = await totp(secret)
    expect(await totp(secret)).not.toBe(first)
  })

  test('a member asked for a second factor types the code of their own', async ({ page }) => {
    const who = `factor@${domain}`
    const { owner } = await ownerSession(env)
    const person = await register(env, who, await invite(env, owner, who))
    await person.p.ok('POST', '/api/v1/auth/account-token', {})
    await enrollFactor(env, person)
    sql(
      env,
      `INSERT INTO tenant_members (user_id, tenant_id, role)
         SELECT ${lit(person.id)}, id, 'viewer' FROM tenants WHERE slug = ${lit(env.slug)}
         ON CONFLICT DO NOTHING;
       INSERT INTO user_identities (user_id, issuer, subject, source)
         VALUES (${lit(person.id)}, 'https://accounts.google.com', ${lit(`sub-${who}`)}, 'sso')`
    )
    personal(who)

    await signIn(page, '&redirect=%2Ffindings', who)
    await page.waitForURL((u) => u.pathname === '/two-factor-setup', { timeout: 30_000 })
    const code = page.getByLabel('Authentication code')
    const right = await totp(person.secret!)
    await code.fill(right === '000000' ? '111111' : '000000')
    await expect(page.getByRole('alert').first()).toBeVisible()
    await code.fill(right)
    await expectWorkingFindings(page)

    // A refresh keeps it.
    await page.context().clearCookies({ name: 'auth_token' })
    await page.goto('/findings')
    await expectWorkingFindings(page)
  })

  test('the provider spares the code only when it proves a second factor', async ({ page }) => {
    const who = `factor@${domain}`
    // Signed in with a password there: no proof, the code is asked.
    await signIn(page, '&redirect=%2Ffindings', who, ['pwd'])
    await page.waitForURL((u) => u.pathname === '/two-factor-setup', { timeout: 30_000 })
    await expect(page.getByLabel('Authentication code')).toBeVisible()

    await page.context().clearCookies()
    await page.unrouteAll()
    await signIn(page, '&redirect=%2Ffindings', who, ['pwd', 'totp', 'mfa'])
    await expectWorkingFindings(page)
  })

  test('without a second factor the page says the one next step', async ({ page }) => {
    personal(email)
    await signIn(page, '&redirect=%2Ffindings')
    await expect(page.getByText(/An administrator of the organization can help you/)).toBeVisible({
      timeout: 30_000,
    })
    await expect(page.getByRole('button', { name: 'Try again' })).toHaveCount(0)

    sql(
      env,
      `UPDATE users SET auth_provider = 'local',
              password_hash = (SELECT password_hash FROM users WHERE email = ${lit(env.ownerEmail)})
        WHERE email = ${lit(email)}`
    )
    await page.reload()
    await page.getByRole('button', { name: 'Sign in with email and password' }).click()
    await page.waitForURL((u) => u.pathname === '/login', { timeout: 30_000 })
    await expect(page.getByLabel('Email')).toBeVisible()

    // The same button leads there while the organization accepts only its own
    // sign-in: two-factor is set up at the password sign-in.
    setRules(env, { ssoEnforced: true })
    await page.waitForLoadState('networkidle')
    await page.getByLabel('Email').fill(email)
    await page.getByLabel('Password', { exact: true }).fill(env.ownerPassword)
    await page.getByRole('button', { name: 'Sign in', exact: true }).click()
    const key = page
      .locator('code')
      .filter({ hasText: /^[A-Z2-7 ]{16,}$/ })
      .first()
    await expect(key).toBeVisible({ timeout: 30_000 })
    const secret = (await key.textContent())!.replace(/\s/g, '')
    await page.getByLabel('Authentication code').fill(await totp(secret))
    await page.getByLabel('I have saved my backup codes').check({ timeout: 30_000 })
    await page.getByRole('button', { name: 'Continue' }).click()
    await page.waitForURL((u) => u.pathname !== '/login', { timeout: 30_000 })

    // From now on the organization's sign-in asks for that code.
    await page.context().clearCookies()
    await page.unrouteAll()
    await signIn(page, '&redirect=%2Ffindings')
    await page.waitForURL((u) => u.pathname === '/two-factor-setup', { timeout: 30_000 })
    await page.getByLabel('Authentication code').fill(await totp(secret))
    await expectWorkingFindings(page)
  })
})
