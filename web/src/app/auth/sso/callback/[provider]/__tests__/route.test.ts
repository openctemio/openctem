import { beforeEach, describe, expect, it, vi } from 'vitest'
import type { NextRequest } from 'next/server'

// redirect() never returns in Next.js: it throws. The mock does the same so a
// test sees the first redirect the handler takes, and nothing after it runs.
class Redirect extends Error {
  constructor(public to: string) {
    super(`redirect:${to}`)
  }
}

const cookieJar = new Map<string, string>()
const deleted: string[] = []
const written = new Map<string, unknown[]>()
const landing = () => written.get('sso_landing')
vi.mock('next/headers', () => ({
  cookies: vi.fn(async () => ({
    get: (name: string) => (cookieJar.has(name) ? { name, value: cookieJar.get(name) } : undefined),
    set: (name: string, value: string, options: unknown) => written.set(name, [value, options]),
    delete: (name: string) => deleted.push(name),
  })),
}))
vi.mock('next/navigation', () => ({
  redirect: vi.fn((to: string) => {
    throw new Redirect(to)
  }),
}))
const handleSSOCallback = vi.fn()
vi.mock('@/features/sso/actions/sso-auth-actions', () => ({
  handleSSOCallback: (...args: unknown[]) => handleSSOCallback(...args),
}))

import { bindingCookieName } from '@/features/auth/lib/browser-binding'
import { GET } from '../route'

async function callback(provider: string, query: string): Promise<string> {
  const url = new URL(`https://app.example.com/auth/sso/callback/${provider}?${query}`)
  const request = { nextUrl: url } as unknown as NextRequest
  try {
    await GET(request, { params: Promise.resolve({ provider }) })
  } catch (e) {
    if (e instanceof Redirect) return e.to
    throw e
  }
  throw new Error('the handler returned without a redirect')
}

describe('organization SSO callback route handler', () => {
  beforeEach(() => {
    cookieJar.clear()
    deleted.length = 0
    written.clear()
    handleSSOCallback.mockReset()
    handleSSOCallback.mockResolvedValue({ success: true, data: { tenant_slug: 'acme' } })
  })

  it('is a route handler, so the callback may write the session cookies', async () => {
    const mod = await import('../route')
    expect(typeof mod.GET).toBe('function')
    expect(mod.dynamic).toBe('force-dynamic')
  })

  it('hands a sign-in test to the API and leaves a sign-in or link under way alone', async () => {
    cookieJar.set('sso_state', 'mine')
    cookieJar.set(bindingCookieName('sso'), 'bind')
    cookieJar.set('sso_link_intent', 'okta')
    expect(await callback('okta', 'code=c%26x&state=test.abc')).toBe(
      '/api/v1/auth/sso-test/okta/callback?state=test.abc&code=c%26x'
    )
    expect(
      await callback('okta', 'error=access_denied&error_description=%3Cscript%3E&state=test.abc')
    ).toBe('/api/v1/auth/sso-test/okta/callback?state=test.abc&error=access_denied')
    expect(deleted).toEqual([])
    expect(handleSSOCallback).not.toHaveBeenCalled()
    // An unknown provider never becomes a path.
    expect(await callback('../admin', 'code=c&state=test.abc')).toMatch(/^\/login\?/)
  })

  it('refuses an unknown provider before calling the backend', async () => {
    cookieJar.set('sso_org', 'acme')
    expect(await callback('github', 'code=c&state=s')).toBe(
      '/login?error=invalid_provider'
    )
    expect(landing()).toEqual([
      'acme',
      { httpOnly: true, secure: true, sameSite: 'lax', path: '/auth/continue', maxAge: 60 },
    ])
    expect(handleSSOCallback).not.toHaveBeenCalled()
  })

  it('never echoes the provider error text on the login page', async () => {
    const to = await callback('entra_id', 'error=access_denied&error_description=%3Cscript%3E')
    expect(to).toBe('/login?error=provider_error')
    expect(to).not.toContain('script')
    expect(handleSSOCallback).not.toHaveBeenCalled()
  })

  it('needs both code and state', async () => {
    expect(await callback('okta', 'code=c')).toBe('/login?error=missing_params')
    expect(handleSSOCallback).not.toHaveBeenCalled()
  })

  // The callback's token has no organization in it. Sent straight to the page,
  // the app stayed on "Loading..." and "Open" on the account page did nothing.
  it('completes the sign-in at /auth/continue, which opens the organization', async () => {
    cookieJar.set('sso_redirect', '/findings?severity=high')
    cookieJar.set('sso_org', 'acme')
    expect(await callback('entra_id', 'code=c&state=s')).toBe(
      '/auth/continue?next=%2Ffindings%3Fseverity%3Dhigh'
    )
    expect(landing()).toEqual([
      'acme',
      { httpOnly: true, secure: true, sameSite: 'lax', path: '/auth/continue', maxAge: 60 },
    ])
    expect(handleSSOCallback).toHaveBeenCalledWith('entra_id', 'c', 's')
    expect(deleted).toContain('sso_org')
  })

  it.each(['//evil.example', 'https://evil.example/', 'javascript:alert(1)', '/\\evil.example'])(
    'ignores an off-site sso_redirect cookie: %j',
    async (bad) => {
      cookieJar.set('sso_redirect', bad)
      expect(await callback('entra_id', 'code=c&state=s')).toBe('/auth/continue')
    }
  )

  it('names the organization of the API answer, never the one the browser asked for', async () => {
    cookieJar.set('sso_org', 'asked-for')
    await callback('entra_id', 'code=c&state=s&org=in-the-address')
    expect(landing()?.[0]).toBe('acme')
  })

  it('leaves no organization behind after a refusal', async () => {
    cookieJar.set('sso_org', 'acme')
    handleSSOCallback.mockResolvedValue({ success: false, code: 'SSO_NOT_A_MEMBER' })
    await callback('entra_id', 'code=c&state=s')
    await callback('entra_id', 'error=access_denied')
    expect(landing()).toBeUndefined()
  })

  it('maps the API refusal code, never its text, and keeps the organization', async () => {
    cookieJar.set('sso_org', 'acme')
    handleSSOCallback.mockResolvedValue({
      success: false,
      code: 'SSO_NOT_A_MEMBER',
      error: '<b>raw</b>',
    })
    const to = await callback('entra_id', 'code=c&state=s')
    expect(to.startsWith('/login?error=')).toBe(true)
    expect(to).toContain('org=acme')
    expect(to).not.toContain('raw')
  })

  it('signing in again to confirm an action comes back to that page, in that organization', async () => {
    cookieJar.set('sso_org', 'acme')
    cookieJar.set('sso_redirect', '/settings/team')
    cookieJar.set('sso_reauth', '1')
    expect(await callback('google_workspace', 'code=c&state=s')).toBe(
      '/auth/continue?next=%2Fsettings%2Fteam'
    )
  })

  it('says that the provider confirmed no new sign-in, and keeps the way back', async () => {
    cookieJar.set('sso_org', 'acme')
    cookieJar.set('sso_redirect', '/settings/team')
    cookieJar.set('sso_reauth', '1')
    handleSSOCallback.mockResolvedValue({ success: false, code: 'SSO_SIGN_IN_NOT_FRESH' })
    const to = new URL(
      await callback('google_workspace', 'code=c&state=s'),
      'https://app.example.com'
    )
    expect(to.pathname).toBe('/login')
    expect(Object.fromEntries(to.searchParams)).toEqual({
      error: 'not_fresh',
      org: 'acme',
      reauth: '1',
      redirect: '/settings/team',
    })
  })

  it.each([
    ['a provider error', 'okta', 'error=access_denied'],
    ['missing params', 'okta', 'code=c'],
  ])('signing in again stays on the sign-in page after %s', async (_label, provider, query) => {
    cookieJar.set('sso_reauth', '1')
    expect(await callback(provider, query)).toContain('reauth=1')
    expect(deleted).toContain('sso_reauth')
  })

  it.each([
    ['an unknown provider', 'github', 'code=c&state=s'],
    ['a provider error', 'okta', 'error=access_denied'],
    ['missing params', 'okta', 'code=c'],
  ])('clears the single-use attempt cookies on %s', async (_label, provider, query) => {
    cookieJar.set('sso_redirect', '/findings')
    await callback(provider, query)
    expect(deleted).toEqual(
      expect.arrayContaining(['sso_state', 'sso_redirect', bindingCookieName('sso')])
    )
  })

  it('hands a link round trip to the link route without consuming the attempt cookies', async () => {
    cookieJar.set('sso_link_intent', 'entra_id')
    const to = await callback('entra_id', 'code=c&state=s')
    expect(to).toBe('/auth/sso/link/entra_id?code=c&state=s')
    expect(handleSSOCallback).not.toHaveBeenCalled()
    expect(deleted).not.toContain('sso_state')
  })

  it('does not hand over when the link intent is for another provider', async () => {
    cookieJar.set('sso_link_intent', 'okta')
    await callback('entra_id', 'code=c&state=s')
    expect(handleSSOCallback).toHaveBeenCalled()
  })
})
