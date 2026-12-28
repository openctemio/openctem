/**
 * The browser side of X-Page-Organization (src/lib/page-organization.ts): every
 * API call states the organization the tab renders, and after a 409
 * ORGANIZATION_MISMATCH the tab ends in one organization by itself: one
 * renewal, a read repeated once, a write never repeated silently.
 */
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest'

const toastError = vi.fn()
vi.mock('sonner', () => ({ toast: { error: (...a: unknown[]) => toastError(...a) } }))

import { env } from '@/lib/env'

let client: typeof import('@/lib/api/client')
let epoch: typeof import('@/lib/tenant-epoch')
let page: typeof import('@/lib/page-organization')
let evidence: typeof import('@/features/pentest/lib/upload-evidence')

const HEADER = 'x-page-organization'
const originalFetch = window.fetch

/** The browser: the cookie names an organization, the access token has its own. */
let tokenOrg: string
let refreshAnswer: (() => Response) | null
let seen: { url: string; method: string; stated: string | null; answered: number }[]

function setTenantCookie(id: string | null) {
  document.cookie =
    id === null
      ? `${env.cookies.tenant}=; expires=Thu, 01 Jan 1970 00:00:00 GMT; path=/`
      : `${env.cookies.tenant}=${encodeURIComponent(JSON.stringify({ id }))}; path=/`
}
const json = (status: number, body: unknown) =>
  new Response(JSON.stringify(body), { status, headers: { 'content-type': 'application/json' } })
const mismatch = () => json(409, { code: 'ORGANIZATION_MISMATCH', message: 'x' })
const calls = (path: string) => seen.filter((s) => s.url.endsWith(path))

async function webServer(input: RequestInfo | URL, init?: RequestInit): Promise<Response> {
  const url = String(input)
  const stated = new Headers(init?.headers).get(HEADER)
  const answer = () => {
    if (url.endsWith('/api/auth/refresh')) {
      if (refreshAnswer) return refreshAnswer()
      if (stated && stated !== epoch.readTenantCookieId()) {
        return json(409, { success: false, error: { code: 'ORGANIZATION_MISMATCH' } })
      }
      tokenOrg = epoch.readTenantCookieId()!
      return json(200, { success: true, data: {} })
    }
    return stated && stated !== tokenOrg ? mismatch() : json(200, { ranIn: tokenOrg })
  }
  const res = answer()
  seen.push({ url, method: init?.method ?? 'GET', stated, answered: res.status })
  return res
}

beforeEach(async () => {
  vi.resetModules()
  window.localStorage.clear()
  toastError.mockClear()
  seen = []
  refreshAnswer = null
  tokenOrg = 'org-b'
  client = await import('@/lib/api/client')
  epoch = await import('@/lib/tenant-epoch')
  page = await import('@/lib/page-organization')
  evidence = await import('@/features/pentest/lib/upload-evidence')
  window.fetch = webServer as typeof fetch
  page.installPageOrganizationFetch()
  epoch.setActiveTenantId('org-b')
  setTenantCookie('org-b')
})
afterEach(() => {
  window.fetch = originalFetch
  vi.unstubAllGlobals()
  setTenantCookie(null)
})

describe('what states the organization', () => {
  it('the API client, csrfFetch, a plain fetch and the renewal do', async () => {
    await client.get('/api/v1/findings')
    await client.csrfFetch('/api/v1/letters/1/pdf')
    await fetch('/api/v1/exports')
    await fetch(new URL('/api/auth/refresh', window.location.origin), { method: 'POST' })
    expect(seen.map((s) => s.stated)).toEqual(['org-b', 'org-b', 'org-b', 'org-b'])
  })

  it('takes it from the page, not from the cookie', async () => {
    setTenantCookie('org-a')
    await fetch('/api/v1/exports')
    expect(seen[0].stated).toBe('org-b')
  })

  it('a page without an organization, another origin and other routes do not', async () => {
    await fetch('https://elsewhere.example.test/api/v1/findings')
    await fetch('/api/auth/switch-team', { method: 'POST' })
    epoch.setActiveTenantId(null)
    await fetch('/api/v1/users/me')
    expect(seen.map((s) => s.stated)).toEqual([null, null, null])
  })

  it('keeps the headers of the call', async () => {
    const spy = vi.fn(async (..._a: unknown[]) => new Response('{}'))
    const win = { fetch: spy, location: window.location } as unknown as Window & typeof globalThis
    page.installPageOrganizationFetch(win)
    page.installPageOrganizationFetch(win)
    await win.fetch('/api/v1/x', { method: 'POST', headers: { 'X-CSRF-Token': 't' } })
    expect(spy).toHaveBeenCalledTimes(1)
    const sent = new Headers((spy.mock.calls[0][1] as RequestInit).headers)
    expect([sent.get('x-csrf-token'), sent.get(HEADER)]).toEqual(['t', 'org-b'])
  })

  it('the evidence upload does', () => {
    const set = vi.fn()
    class FakeXhr {
      upload = {}
      open = vi.fn()
      send = vi.fn()
      setRequestHeader = set
    }
    vi.stubGlobal('XMLHttpRequest', FakeXhr)
    void evidence.uploadEvidence(new File(['x'], 'a.txt'), { failedMessage: () => 'failed' })
    expect(set).toHaveBeenCalledWith('X-Page-Organization', 'org-b')
  })
})

describe('after a refusal: the token is for another organization than tab and cookie', () => {
  beforeEach(() => {
    tokenOrg = 'org-a'
  })

  it('renews once and repeats a read once', async () => {
    await expect(client.get('/api/v1/findings')).resolves.toEqual({ ranIn: 'org-b' })
    expect(calls('/api/v1/findings').map((s) => s.answered)).toEqual([409, 200])
    expect(calls('/api/auth/refresh')).toHaveLength(1)
    expect(toastError).not.toHaveBeenCalled()
  })

  it('renews even when another tab renewed a moment ago', async () => {
    window.localStorage.setItem('openctem:auth-refresh-at', String(Date.now()))
    await expect(client.get('/api/v1/findings')).resolves.toEqual({ ranIn: 'org-b' })
  })

  it('does not repeat a write: it says so once, and the next try works', async () => {
    const save = () => client.post('/api/v1/findings', { title: 't' })
    await expect(save()).rejects.toMatchObject({ code: 'ORGANIZATION_MISMATCH', statusCode: 409 })
    expect(calls('/api/v1/findings')).toHaveLength(1)
    expect(calls('/api/auth/refresh')).toHaveLength(1)
    expect(toastError).toHaveBeenCalledTimes(1)
    expect(toastError.mock.calls[0][0]).toBe('Not saved')
    // The tab was not reset: the form is still there.
    expect(epoch.getActiveTenantId()).toBe('org-b')
    await expect(save()).resolves.toEqual({ ranIn: 'org-b' })
  })

  it('shares one renewal between requests refused together', async () => {
    const reads = ['a', 'b', 'c', 'd'].map((p) => client.get(`/api/v1/${p}`))
    await expect(Promise.all(reads)).resolves.toHaveLength(4)
    expect(calls('/api/auth/refresh')).toHaveLength(1)
  })

  it('does not loop when the renewal did not help', async () => {
    refreshAnswer = () => json(200, { success: true, data: {} })
    await expect(client.get('/api/v1/findings')).rejects.toMatchObject({
      code: 'ORGANIZATION_MISMATCH',
    })
    expect(calls('/api/v1/findings')).toHaveLength(2)
    expect(calls('/api/auth/refresh')).toHaveLength(1)
  })

  it('a read that stays refused never says that something was not saved', async () => {
    refreshAnswer = () => json(200, { success: true, data: {} })
    const refused = await client.get('/api/v1/findings').catch((e: unknown) => e as Error)
    expect(toastError).not.toHaveBeenCalled()
    expect((refused as Error).message).not.toMatch(/saved|nothing was sent/i)
    // A page that hands the error to the shared handler says it is not loaded.
    const { handleApiError } = await import('@/lib/api/error-handler')
    handleApiError(refused, { logError: false })
    expect(toastError.mock.calls.map((c) => c[0])).toEqual(['Not loaded'])
  })

  it('keeps the person signed in when the renewal fails for a server reason', async () => {
    refreshAnswer = () => json(502, { success: false, error: { code: 'REFRESH_FAILED' } })
    await expect(client.get('/api/v1/findings')).rejects.toMatchObject({
      code: 'ORGANIZATION_MISMATCH',
    })
    expect(calls('/api/v1/findings')).toHaveLength(1)
  })

  it('csrfFetch: a read is repeated, a write is returned as refused', async () => {
    const read = await client.csrfFetch('/api/v1/letters/1/pdf')
    expect(read.status).toBe(200)
    tokenOrg = 'org-a'
    const write = await client.csrfFetch('/api/v1/letters', { method: 'POST' })
    expect(write.status).toBe(409)
    expect(await write.json()).toMatchObject({ code: 'ORGANIZATION_MISMATCH' })
    expect(calls('/api/v1/letters')).toHaveLength(1)
    expect(toastError).toHaveBeenCalledTimes(1)
  })
})

describe('after a refusal: another tab switched', () => {
  it('resets the tab instead of renewing', async () => {
    const changed = vi.fn()
    window.addEventListener(epoch.TENANT_CHANGED_EVENT, changed)
    // The switch lands after the page's own check.
    window.fetch = (async (i: RequestInfo | URL, init?: RequestInit) => {
      setTenantCookie('org-a')
      tokenOrg = 'org-a'
      return webServer(i, init)
    }) as typeof fetch
    page.installPageOrganizationFetch()
    await expect(client.post('/api/v1/findings', {})).rejects.toMatchObject({
      code: 'TENANT_CHANGED',
    })
    expect(changed).toHaveBeenCalled()
    expect(calls('/api/auth/refresh')).toHaveLength(0)
    expect(toastError).not.toHaveBeenCalled()
    window.removeEventListener(epoch.TENANT_CHANGED_EVENT, changed)
  })

  it('a renewal refused for the same reason resets the tab and signs nobody out', async () => {
    const changed = vi.fn()
    window.addEventListener(epoch.TENANT_CHANGED_EVENT, changed)
    setTenantCookie('org-a')
    await expect(client.refreshSession({ force: true })).resolves.toBe(false)
    expect(calls('/api/auth/refresh').map((s) => s.answered)).toEqual([409])
    expect(changed).toHaveBeenCalled()
    window.removeEventListener(epoch.TENANT_CHANGED_EVENT, changed)
  })
})
