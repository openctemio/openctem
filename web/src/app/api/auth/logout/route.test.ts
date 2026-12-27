/** @vitest-environment node */
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest'
import { NextRequest } from 'next/server'

const jar = vi.hoisted(() => new Map<string, string>())
vi.mock('next/headers', () => ({
  cookies: async () => ({
    get: (n: string) => (jar.has(n) ? { name: n, value: jar.get(n) } : undefined),
    has: (n: string) => jar.has(n),
    set: (n: string, v: string) => jar.set(n, v),
    delete: (n: string) => jar.delete(n),
  }),
  headers: async () => new Headers(),
}))
vi.mock('@/lib/cookies-server', () => ({
  removeServerCookie: async (n: string) => void jar.delete(n),
}))

import { env } from '@/lib/env'
import * as route from './route'

const ACCESS = env.auth.cookieName
const REFRESH = env.auth.refreshCookieName

function request(headers: Record<string, string> = {}) {
  return new NextRequest('https://console.example.com/api/auth/logout', {
    method: 'POST',
    headers: {
      host: 'console.example.com',
      origin: 'https://console.example.com',
      cookie: 'csrf_token=pair',
      'x-csrf-token': 'pair',
      ...headers,
    },
  })
}

describe('POST /api/auth/logout', () => {
  beforeEach(() => {
    jar.set(ACCESS, 'access-1')
    jar.set(REFRESH, 'refresh-1')
  })
  afterEach(() => {
    jar.clear()
    vi.unstubAllGlobals()
  })

  it('ends the session on the API, then clears the cookies', async () => {
    const api = vi.fn(async () => new Response('{}', { status: 200 }))
    vi.stubGlobal('fetch', api)
    expect((await route.POST(request())).status).toBe(200)
    const [url, init] = api.mock.calls[0] as unknown as [string, RequestInit]
    expect(url).toContain('/api/v1/auth/logout')
    expect(JSON.parse(String(init.body))).toEqual({ refresh_token: 'refresh-1' })
    expect(jar.has(ACCESS) || jar.has(REFRESH)).toBe(false)
  })

  it('ends the session by the refresh token when the access token is gone', async () => {
    jar.delete(ACCESS)
    const api = vi.fn(async () => new Response('{}', { status: 200 }))
    vi.stubGlobal('fetch', api)
    expect(await (await route.POST(request())).json()).toMatchObject({ confirmed: true })
    const [, init] = api.mock.calls[0] as unknown as [string, RequestInit]
    expect(JSON.parse(String(init.body))).toEqual({ refresh_token: 'refresh-1' })
    expect(jar.has(REFRESH)).toBe(false)
  })

  it.each([
    ['does not answer', () => Promise.reject(new TypeError('fetch failed'))],
    ['answers 500', async () => new Response('', { status: 500 })],
    ['answers 503', async () => new Response('', { status: 503 })],
    ['answers 429', async () => new Response('', { status: 429 })],
    ['answers 404', async () => new Response('', { status: 404 })],
    ['answers 400', async () => new Response('', { status: 400 })],
  ])('tries three times, then signs this browser out when the API %s', async (_name, answer) => {
    const api = vi.fn(answer)
    vi.stubGlobal('fetch', api)
    const log = vi.spyOn(console, 'error').mockImplementation(() => {})
    const res = await route.POST(request())
    expect(res.status).toBe(200)
    expect(await res.json()).toEqual({ success: true, confirmed: false })
    expect(api).toHaveBeenCalledTimes(3)
    expect(jar.has(ACCESS) || jar.has(REFRESH)).toBe(false)
    expect(log).toHaveBeenCalledTimes(1)
    expect(JSON.stringify(log.mock.calls)).not.toMatch(/access-1|refresh-1/)
    log.mockRestore()
  })

  it('is confirmed when a later attempt succeeds', async () => {
    const api = vi
      .fn()
      .mockResolvedValueOnce(new Response('', { status: 503 }))
      .mockResolvedValueOnce(new Response('{}', { status: 200 }))
    vi.stubGlobal('fetch', api)
    expect(await (await route.POST(request())).json()).toMatchObject({ confirmed: true })
    expect(api).toHaveBeenCalledTimes(2)
  })

  it('signs out a browser whose session is already over', async () => {
    vi.stubGlobal(
      'fetch',
      vi.fn(async () => new Response('', { status: 401 }))
    )
    expect((await route.POST(request())).status).toBe(200)
    expect(jar.has(REFRESH)).toBe(false)
  })

  it('counts as signed out when the session and the CSRF cookie are both gone', async () => {
    jar.clear()
    const api = vi.fn()
    vi.stubGlobal('fetch', api)
    expect((await route.POST(request({ cookie: '', 'x-csrf-token': '' }))).status).toBe(200)
    expect(api).not.toHaveBeenCalled()
  })

  it('refuses a request from another site or without the token pair', async () => {
    const api = vi.fn()
    vi.stubGlobal('fetch', api)
    expect((await route.POST(request({ origin: 'https://other.example.com' }))).status).toBe(403)
    expect((await route.POST(request({ 'x-csrf-token': 'wrong' }))).status).toBe(403)
    expect(api).not.toHaveBeenCalled()
    expect(jar.get(REFRESH)).toBe('refresh-1')
  })

  it('has no GET: a link cannot sign anybody out', () => {
    expect('GET' in route).toBe(false)
  })
})
