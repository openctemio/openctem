/**
 * @vitest-environment node
 *
 * A signed-in browser that has no refresh binding yet (its cookie was cleared,
 * or the session is older than the binding) opens pages with an expired access
 * token. Its calls refresh at once, and the API spends a refresh token once:
 * a second use counts as a copied token and ends the session, unless the same
 * browser binding made the first one. So the browser must have one binding
 * before a page makes its first call.
 *
 * The page guard and the API proxy are the real ones; the browser's cookie jar
 * and the API's refresh rule are modelled here.
 * Rules: server/docs/architecture/session-refresh.md
 */
import { AsyncLocalStorage } from 'node:async_hooks'

import { cookies, headers } from 'next/headers'
import { NextRequest, type NextResponse } from 'next/server'
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest'

import { GET as apiGET } from '@/app/api/v1/[...path]/route'
import { isRefreshBinding, REFRESH_BINDING_COOKIE } from '@/lib/refresh-binding'
import { resetServerRefreshFlights } from '@/lib/server-refresh'
import { proxy } from '@/proxy'

vi.mock('next/headers', () => ({ cookies: vi.fn(), headers: vi.fn() }))

const APP = 'https://app.example.com'
const HTML = 'text/html,application/xhtml+xml,*/*;q=0.8'
const requestCookies = new AsyncLocalStorage<Record<string, string>>()

/** The API's rule: one use per refresh token, then the same binding only. */
function apiSession(first: string) {
  let current = first
  const spent = new Map<string, { binding: string; next: string }>()
  const state = { refreshes: 0, alive: true }
  const refresh = (token: string, binding: string) => {
    state.refreshes += 1
    const used = spent.get(token)
    if (state.alive && used && used.binding && used.binding === binding) return used.next
    if (!state.alive || token !== current) {
      state.alive = false
      return undefined
    }
    current = `${first}${spent.size + 2}`
    spent.set(token, { binding, next: current })
    return current
  }
  return { state, refresh }
}

/** One browser: every request sends the jar as it is, every answer updates it. */
function browser(refreshToken: string) {
  const jar: Record<string, string> = {
    refresh_token: refreshToken,
    app_tenant: JSON.stringify({ id: '01a12aa1-8071-74f1-999a-9de298f5b787', slug: 't' }),
  }
  const cookieHeader = () =>
    Object.entries(jar)
      .map(([k, v]) => `${k}=${encodeURIComponent(v)}`)
      .join('; ')
  const receive = (res: Response) => {
    for (const c of (res as NextResponse).cookies.getAll()) jar[c.name] = c.value
  }
  /** Sends a page request; its answer arrives when the caller says so. */
  const sendPage = (path: string, accept = HTML) =>
    proxy(new NextRequest(`${APP}${path}`, { headers: { cookie: cookieHeader(), accept } }))
  /** Loads a page the way a browser does, redirects included. */
  const openPage = (path: string) => {
    for (let i = 0; i < 5; i += 1) {
      const res = sendPage(path)
      receive(res)
      if (!res.headers.get('location')) return
    }
    throw new Error('the page never loads')
  }
  const callApi = async () => {
    const values = { ...jar }
    const res = await requestCookies.run(values, () =>
      apiGET(new NextRequest(`${APP}/api/v1/users/me`), {
        params: Promise.resolve({ path: ['users', 'me'] }),
      })
    )
    return { status: res.status, arrive: () => receive(res) }
  }
  return { jar, receive, sendPage, openPage, callApi }
}

/** A new browser each time: the page guard remembers a session for a minute. */
let sessions = 0

describe('a signed-in browser without a refresh binding', () => {
  let api: ReturnType<typeof apiSession>
  let token = ''

  beforeEach(() => {
    sessions += 1
    token = `head.refresh${sessions}.sign`
    api = apiSession(token)
    vi.mocked(cookies).mockImplementation(
      async () =>
        ({
          get: (name: string) => {
            const value = requestCookies.getStore()?.[name]
            return value === undefined ? undefined : { name, value }
          },
        }) as unknown as Awaited<ReturnType<typeof cookies>>
    )
    vi.mocked(headers).mockImplementation(
      async () =>
        new Headers({
          'user-agent': 'Browser/1.0',
          cookie: Object.entries(requestCookies.getStore() ?? {})
            .map(([k, v]) => `${k}=${encodeURIComponent(v)}`)
            .join('; '),
        }) as unknown as Awaited<ReturnType<typeof headers>>
    )
    vi.stubGlobal(
      'fetch',
      vi.fn(async (url: string, init?: RequestInit) => {
        const sent = new Headers(init?.headers)
        const json = { 'content-type': 'application/json' }
        if (!url.endsWith('/api/v1/auth/refresh'))
          return new Response('{}', {
            status: sent.get('authorization') ? 200 : 401,
            headers: json,
          })
        const { refresh_token } = JSON.parse(String(init?.body)) as { refresh_token: string }
        const next = api.refresh(refresh_token, sent.get('x-refresh-client-binding') ?? '')
        await new Promise((r) => setTimeout(r, 10))
        if (!next) return new Response('{"code":"UNAUTHORIZED"}', { status: 401, headers: json })
        return new Response(
          JSON.stringify({ access_token: 'access', refresh_token: next, expires_in: 900 }),
          { status: 200, headers: json }
        )
      })
    )
  })

  afterEach(() => {
    resetServerRefreshFlights()
    vi.unstubAllGlobals()
    vi.mocked(cookies).mockReset()
    vi.mocked(headers).mockReset()
  })

  it('opens a page that makes several calls: one refresh, still signed in', async () => {
    const b = browser(token)
    b.openPage('/findings')
    expect(isRefreshBinding(b.jar[REFRESH_BINDING_COOKIE])).toBe(true)
    const answers = await Promise.all([b.callApi(), b.callApi(), b.callApi(), b.callApi()])
    expect(answers.map((a) => a.status)).toEqual([200, 200, 200, 200])
    expect(api.state).toEqual({ refreshes: 1, alive: true })
  })

  it('restores two pages at once: both use one binding before their first call', async () => {
    const b = browser(token)
    // Both page requests leave before either answer arrives.
    const first = b.sendPage('/findings')
    const second = b.sendPage('/assets')
    b.receive(first)
    // Sent back for the binding: both answers are in before a page loads.
    if (first.headers.get('location')) {
      b.receive(second)
      b.openPage('/findings')
    }
    const call = b.callApi()
    b.receive(second)
    const later = b.callApi()
    expect([(await call).status, (await later).status]).toEqual([200, 200])
    expect(api.state.alive).toBe(true)
  })

  it('moves to another page in an old tab: its running calls stay with one refresh', async () => {
    const b = browser(token)
    const call = b.callApi()
    b.receive(b.sendPage('/assets', '*/*'))
    const later = b.callApi()
    expect([(await call).status, (await later).status]).toEqual([200, 200])
    expect(api.state).toEqual({ refreshes: 1, alive: true })
  })

  it('loads the page at most one extra time when the cookie never comes back', () => {
    const b = browser(token)
    const answers = Array.from({ length: 10 }, () => b.sendPage('/findings'))
    expect(answers.filter((a) => a.headers.get('location'))).toHaveLength(1)
    expect(answers[0].status).toBe(307)
  })

  it.each(['/findings?severity=high&page=2', '/assets/', '/settings/users?q=a%2Fb'])(
    'sends %s back to the same address, and nothing stores that answer',
    (path) => {
      const res = browser(token).sendPage(path)
      expect(res.headers.get('location')).toBe(`${APP}${path}`)
      expect(res.headers.get('cache-control')).toBe('no-store')
    }
  )

  it.each(['//other.example/x', '/\\other.example/x'])(
    'never sends %s back: it would leave the site',
    (path) => {
      expect(browser(token).sendPage(path).headers.get('location')).toBeNull()
    }
  )
})
