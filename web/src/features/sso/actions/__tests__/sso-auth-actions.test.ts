import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest'

const jar = new Map<string, string>()
const deleted: string[] = []
const written: string[] = []
vi.mock('next/headers', () => ({
  cookies: vi.fn(async () => ({
    get: (name: string) => (jar.has(name) ? { name, value: jar.get(name) } : undefined),
    set: (name: string) => written.push(name),
    delete: (name: string) => deleted.push(name),
  })),
}))
vi.mock('@/lib/cookies-server', () => ({ setServerCookie: vi.fn() }))
vi.mock('@/lib/api/browser-context-headers', () => ({
  browserContextHeaders: vi.fn(async () => ({})),
}))

import { env } from '@/lib/env'
import { bindingCookieName } from '@/features/auth/lib/browser-binding'
import { handleSSOCallback } from '../sso-auth-actions'

const attemptCookies = ['sso_state', 'sso_redirect', bindingCookieName('sso')]

describe('handleSSOCallback after signing in again', () => {
  const fetchMock = vi.fn()
  const calls = () => fetchMock.mock.calls.map(([url]) => new URL(String(url)).pathname)
  beforeEach(() => {
    jar.clear()
    deleted.length = 0
    written.length = 0
    fetchMock.mockReset()
    vi.stubGlobal('fetch', fetchMock)
    jar.set('sso_state', 's')
    jar.set(bindingCookieName('sso'), 'bind')
    jar.set(env.auth.cookieName, 'old.access.token')
    jar.set(env.auth.refreshCookieName, 'old.refresh.token')
  })
  afterEach(() => vi.unstubAllGlobals())
  const signedIn = () =>
    new Response(JSON.stringify({ access_token: 'n.n.n', refresh_token: 'r.r.r' }), {
      status: 200,
      headers: { 'content-type': 'application/json' },
    })

  it('ends the former session once the new one is there', async () => {
    jar.set('sso_reauth', '1')
    fetchMock.mockResolvedValueOnce(signedIn()).mockResolvedValueOnce(new Response('{}'))
    expect((await handleSSOCallback('google_workspace', 'code', 's')).success).toBe(true)
    expect(calls()).toEqual(['/api/v1/auth/sso/google_workspace/callback', '/api/v1/auth/logout'])
    expect(JSON.parse(String(fetchMock.mock.calls[1][1].body))).toEqual({
      refresh_token: 'old.refresh.token',
    })
  })

  // The proxy reads that cookie as "an organization is open" and would skip
  // /auth/continue; only the exchange for the organization's token may set it.
  it('does not mark an organization as open: the token has none', async () => {
    fetchMock.mockResolvedValueOnce(
      new Response(
        JSON.stringify({ access_token: 'n.n.n', refresh_token: 'r.r.r', tenant_slug: 'acme' }),
        { status: 200, headers: { 'content-type': 'application/json' } }
      )
    )
    const got = await handleSSOCallback('entra_id', 'code', 's')
    expect(got.success && got.data.tenant_slug).toBe('acme')
    expect(written).not.toContain(env.cookies.tenant)
  })

  it('keeps the new session when the end of the former one is not confirmed', async () => {
    vi.spyOn(console, 'error').mockImplementation(() => undefined)
    jar.set('sso_reauth', '1')
    fetchMock
      .mockResolvedValueOnce(signedIn())
      .mockImplementation(async () => new Response('{}', { status: 503 }))
    expect((await handleSSOCallback('google_workspace', 'code', 's')).success).toBe(true)
    // Asked again before giving up, as for a sign-out.
    expect(calls().filter((path) => path === '/api/v1/auth/logout')).toHaveLength(3)
  })

  it('keeps the session when the provider confirmed nothing', async () => {
    jar.set('sso_reauth', '1')
    fetchMock.mockResolvedValueOnce(
      new Response(JSON.stringify({ code: 'SSO_SIGN_IN_NOT_FRESH' }), {
        status: 401,
        headers: { 'content-type': 'application/json' },
      })
    )
    const res = await handleSSOCallback('google_workspace', 'code', 's')
    expect(res).toMatchObject({ success: false, code: 'SSO_SIGN_IN_NOT_FRESH' })
    expect(calls()).toEqual(['/api/v1/auth/sso/google_workspace/callback'])
    expect(deleted).not.toContain(env.auth.refreshCookieName)
  })
})

describe('handleSSOCallback single-use cookies', () => {
  beforeEach(() => {
    jar.clear()
    deleted.length = 0
  })

  it('clears the attempt cookies when the state does not match', async () => {
    jar.set('sso_state', 'right')
    jar.set('sso_redirect', '/findings')
    jar.set(bindingCookieName('sso'), 'bind')
    const res = await handleSSOCallback('okta', 'code', 'wrong')
    expect(res.success).toBe(false)
    for (const name of attemptCookies) expect(deleted).toContain(name)
  })

  it('clears the attempt cookies when the browser binding is missing', async () => {
    jar.set('sso_state', 's')
    jar.set('sso_redirect', '/findings')
    const res = await handleSSOCallback('okta', 'code', 's')
    expect(res.success).toBe(false)
    for (const name of attemptCookies) expect(deleted).toContain(name)
  })

  it('clears the attempt cookies when no state cookie exists', async () => {
    jar.set('sso_redirect', '/findings')
    const res = await handleSSOCallback('okta', 'code', 's')
    expect(res.success).toBe(false)
    for (const name of attemptCookies) expect(deleted).toContain(name)
  })
})
