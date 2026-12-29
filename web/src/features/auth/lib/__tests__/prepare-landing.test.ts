/**
 * prepareLanding (sign-in-landing.ts): the one organization's refusal is
 * carried to the account space, so it can name the reason and its next step.
 */
import { beforeEach, describe, expect, it, vi } from 'vitest'

const store = new Map<string, string>()
vi.mock('next/headers', () => ({
  cookies: async () => ({
    get: (name: string) => (store.has(name) ? { value: store.get(name) } : undefined),
    set: (name: string, value: string) => store.set(name, value),
    delete: (name: string) => store.delete(name),
  }),
}))
vi.mock('@/lib/api/browser-context-headers', () => ({ browserContextHeaders: async () => ({}) }))

import { env } from '@/lib/env'
import { landingHref } from '../continue-href'
import { prepareLanding } from '../sign-in-landing'

const ORG = '0b1e2c3d-0000-4000-8000-000000000001'

/** The API: an account token, one membership, and the organization's answer. */
function api(
  exchange: { status: number; body: Record<string, unknown> },
  admission?: string,
  row: Record<string, unknown> = {}
) {
  return vi.fn(async (url: string) => {
    const json = (status: number, body: unknown) =>
      new Response(JSON.stringify(body), {
        status,
        headers: { 'Content-Type': 'application/json' },
      })
    if (url.endsWith('/auth/account-token'))
      return json(200, { access_token: 'acct', refresh_token: 'r2', expires_in: 900 })
    if (url.includes('/users/me/tenants'))
      return json(200, [{ id: ORG, slug: 'acme', name: 'Acme', role: 'member', admission, ...row }])
    if (url.endsWith('/auth/token')) return json(exchange.status, exchange.body)
    return json(404, {})
  })
}

describe("prepareLanding after an organization's single sign-on", () => {
  const OTHER = '0b1e2c3d-0000-4000-8000-000000000002'

  /** A member of two organizations; the token request answers for the one asked. */
  function twoOrganizations(other: Record<string, unknown> = {}) {
    const rows = [
      { id: ORG, slug: 'acme', name: 'Acme', role: 'member', admission: 'OWN_SIGN_IN_REQUIRED' },
      { id: OTHER, slug: 'globex', name: 'Globex', role: 'viewer', admission: 'open', ...other },
    ]
    return vi.fn(async (url: string, init?: RequestInit) => {
      const json = (status: number, body: unknown) =>
        new Response(JSON.stringify(body), {
          status,
          headers: { 'Content-Type': 'application/json' },
        })
      if (url.endsWith('/auth/account-token'))
        return json(200, { access_token: 'acct', refresh_token: 'r2', expires_in: 900 })
      if (url.includes('/users/me/tenants')) return json(200, rows)
      const asked = JSON.parse(String(init?.body)) as { tenant_id: string }
      const row = rows.find((r) => r.id === asked.tenant_id)!
      return json(200, {
        access_token: `org-${row.slug}`,
        tenant_id: row.id,
        tenant_slug: row.slug,
        role: row.role,
      })
    })
  }

  beforeEach(() => {
    store.clear()
    store.set(env.auth.refreshCookieName, 'r1')
  })

  it('opens the organization signed in to, over the one an earlier session had open', async () => {
    store.set(env.cookies.tenant, JSON.stringify({ id: ORG, slug: 'acme' }))
    store.set(env.cookies.accountOnly, '1')
    store.set(env.cookies.pendingTenants, '[]')
    vi.stubGlobal('fetch', twoOrganizations())
    await expect(prepareLanding('globex')).resolves.toEqual({
      kind: 'organization',
      tenantId: OTHER,
    })
    expect(store.get(env.auth.cookieName)).toBe('org-globex')
    expect(JSON.parse(store.get(env.cookies.tenant)!)).toMatchObject({ id: OTHER, slug: 'globex' })
    expect(store.has(env.cookies.accountOnly)).toBe(false)
    expect(store.has(env.cookies.pendingTenants)).toBe(false)
  })

  it('a bare name left in the organization cookie by an older version is replaced', async () => {
    store.set(env.cookies.tenant, 'globex')
    vi.stubGlobal('fetch', twoOrganizations())
    await prepareLanding('globex')
    expect(JSON.parse(store.get(env.cookies.tenant)!)).toMatchObject({ id: OTHER })
  })

  it('no membership there: the picker, and no organization opened', async () => {
    const fetchMock = twoOrganizations()
    vi.stubGlobal('fetch', fetchMock)
    await expect(prepareLanding('initech')).resolves.toEqual({ kind: 'choose' })
    expect(fetchMock.mock.calls.some(([url]) => url.endsWith('/auth/token'))).toBe(false)
    expect(store.has(env.cookies.tenant)).toBe(false)
  })

  it('the organization refuses the session: its reason, nothing opened', async () => {
    vi.stubGlobal('fetch', twoOrganizations({ admission: 'MFA_IDP_EVIDENCE_REQUIRED' }))
    await expect(prepareLanding('globex')).resolves.toEqual({
      kind: 'account',
      refusal: { code: 'MFA_IDP_EVIDENCE_REQUIRED', slug: 'globex' },
    })
    expect(store.has(env.cookies.tenant)).toBe(false)
  })
})

describe('prepareLanding', () => {
  beforeEach(() => {
    store.clear()
    store.set(env.auth.refreshCookieName, 'r1')
  })

  it.each(['SSO_REQUIRED', 'OWN_SIGN_IN_REQUIRED', 'MFA_IDP_EVIDENCE_REQUIRED'])(
    'refused with %s: the account space, with the code and the organization',
    async (code) => {
      vi.stubGlobal('fetch', api({ status: 403, body: { code } }))
      await expect(prepareLanding()).resolves.toEqual({
        kind: 'account',
        refusal: { code, slug: 'acme' },
      })
      // The session stays (account-only), no organization is selected.
      expect(store.get(env.cookies.accountOnly)).toBe('1')
      expect(store.has(env.cookies.tenant)).toBe(false)
    }
  )

  it('the listing already names the refusal: no token request, the account space says why', async () => {
    const fetchMock = api({ status: 200, body: { access_token: 'org' } }, 'SSO_REQUIRED')
    vi.stubGlobal('fetch', fetchMock)
    await expect(prepareLanding()).resolves.toEqual({
      kind: 'account',
      refusal: { code: 'SSO_REQUIRED', slug: 'acme' },
    })
    expect(fetchMock.mock.calls.some(([url]) => String(url).endsWith('/auth/token'))).toBe(false)
    expect(store.has(env.cookies.tenant)).toBe(false)
  })

  it.each(['open', 'MFA_ENROLLMENT_REQUIRED'])(
    'admission %s: the token request still decides',
    async (admission) => {
      const fetchMock = api({ status: 403, body: { code: 'SSO_REQUIRED' } }, admission)
      vi.stubGlobal('fetch', fetchMock)
      await expect(prepareLanding()).resolves.toEqual({
        kind: 'account',
        refusal: { code: 'SSO_REQUIRED', slug: 'acme' },
      })
      expect(fetchMock.mock.calls.some(([url]) => String(url).endsWith('/auth/token'))).toBe(true)
    }
  )

  it.each([429, 503])(
    'a %i from the token request: unavailable, not the plain account space',
    async (status) => {
      vi.stubGlobal('fetch', api({ status, body: { code: 'RATE_LIMIT_EXCEEDED' } }))
      await expect(prepareLanding()).resolves.toEqual({ kind: 'unavailable' })
    }
  )

  // Nothing is opened, so nothing sends the person back to the closed one.
  it('a member whose only organization is suspended: the account space with the reason', async () => {
    const fetchMock = api({ status: 403, body: {} }, 'ORGANIZATION_SUSPENDED')
    vi.stubGlobal('fetch', fetchMock)
    const landing = await prepareLanding()
    expect(landing).toEqual({
      kind: 'account',
      refusal: { code: 'ORGANIZATION_SUSPENDED', slug: 'acme' },
    })
    expect(landingHref(landing, '/')).toBe(
      '/account/organizations?notice=organization_suspended&org=acme'
    )
    expect(fetchMock.mock.calls.some(([url]) => String(url).endsWith('/auth/token'))).toBe(false)
    expect(store.has(env.cookies.tenant)).toBe(false)
  })

  // The organization waits for its deletion and this person owns it: the
  // account space offers to cancel, whatever else the organization asks.
  it.each(['ORGANIZATION_SUSPENDED', 'MFA_ENROLLMENT_REQUIRED', 'SSO_REQUIRED'])(
    'an owner whose organization waits for deletion (%s): the account space, nothing opened',
    async (admission) => {
      const fetchMock = api({ status: 403, body: { code: admission } }, admission, {
        role: 'owner',
        deletion_due_at: '2027-01-01T00:00:00Z',
      })
      vi.stubGlobal('fetch', fetchMock)
      await expect(prepareLanding()).resolves.toEqual({ kind: 'account' })
      expect(fetchMock.mock.calls.some(([url]) => String(url).endsWith('/auth/token'))).toBe(false)
      expect(store.get(env.cookies.accountOnly)).toBe('1')
    }
  )

  it('two-factor required: the setup step, not the account space', async () => {
    vi.stubGlobal('fetch', api({ status: 403, body: { code: 'MFA_ENROLLMENT_REQUIRED' } }))
    await expect(prepareLanding()).resolves.toEqual({ kind: 'two_factor', tenantId: ORG })
  })

  it('admitted: the organization is selected', async () => {
    vi.stubGlobal(
      'fetch',
      api({
        status: 200,
        body: { access_token: 'org', tenant_id: ORG, tenant_slug: 'acme', role: 'member' },
      })
    )
    await expect(prepareLanding()).resolves.toEqual({ kind: 'organization', tenantId: ORG })
    expect(store.get(env.cookies.tenant)).toContain('"slug":"acme"')
  })
})
