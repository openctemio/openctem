/**
 * @vitest-environment node
 *
 * A page states the organization its request was made for
 * (X-Page-Organization, src/lib/page-organization.ts). The proxy compares it
 * with the organization of the access token it is about to use and answers
 * 409 ORGANIZATION_MISMATCH without calling the API when they differ. The
 * header is never forwarded and never selects anything.
 *
 * One browser (a cookie jar shared by its tabs, changed when an answer
 * arrives) runs against the real route handlers and an API that rotates
 * refresh tokens like the real one: a spent token is accepted again only
 * within the grace (30 s on /auth/refresh, 5 s on /auth/token) while its
 * successor is unused; any other reuse ends the session.
 */
import { AsyncLocalStorage } from 'node:async_hooks'

import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest'
import { NextRequest } from 'next/server'

import { DELETE as v1DELETE, GET as v1GET, POST as v1POST } from '@/app/api/v1/[...path]/route'
import { POST as refreshPOST } from '@/app/api/auth/refresh/route'
import { POST as switchPOST } from '@/app/api/auth/switch-team/route'
import { resetServerRefreshFlights } from '@/lib/server-refresh'

const current = vi.hoisted(() => ({ request: null as unknown as AsyncLocalStorage<NextRequest> }))
vi.mock('next/headers', () => ({
  cookies: async () => current.request.getStore()!.cookies,
  headers: async () => current.request.getStore()!.headers,
}))
current.request = new AsyncLocalStorage<NextRequest>()

const APP = 'https://app.example.test'
const A = '01a12aa1-8071-74f1-999a-9de298f5b787'
const B = '02b12aa1-8071-74f1-999a-9de298f5b787'
const HEADER = 'x-page-organization'
const CONVERSATION = '03c12aa1-8071-74f1-999a-9de298f5b787'

const b64 = (o: object) => Buffer.from(JSON.stringify(o)).toString('base64url')
const mint = (tenant?: string, ttl = 900) =>
  `${b64({ alg: 'HS256' })}.${b64({ id: 'u1', tenant, exp: Math.floor(Date.now() / 1000) + ttl })}.sig`
const orgOf = (token: string | undefined): string | undefined =>
  token ? JSON.parse(Buffer.from(token.split('.')[1], 'base64url').toString()).tenant : undefined

type Answer = { status: number; body: unknown }
interface Sent {
  path: string
  method: string
  org?: string
  headers: Headers
}

let jar: Map<string, string>
let sent: Sent[]
let gates: Map<string, Promise<void>>
let refreshes: { path: string; org: string }[]
let sessionEnded: boolean
let rotated: Map<string, { at: number; next: string }>
let count: number
let day = Date.parse('2026-01-02T03:04:05Z')

function rotate(presented: string, graceMs: number): string | null {
  if (sessionEnded) return null
  const before = rotated.get(presented)
  if (before) {
    if (Date.now() - before.at <= graceMs && !rotated.has(before.next)) return before.next
    sessionEnded = true
    return null
  }
  const next = `R${++count}`
  rotated.set(presented, { at: Date.now(), next })
  return next
}

async function api(url: string, init: RequestInit = {}): Promise<Response> {
  const path = new URL(url).pathname.replace('/api/v1/', '')
  const json = ({ status, body }: Answer) =>
    new Response(JSON.stringify(body), {
      status,
      headers: { 'content-type': 'application/json' },
    })
  if (path === 'auth/refresh' || path === 'auth/token') {
    const b = JSON.parse(String(init.body)) as { refresh_token: string; tenant_id: string }
    refreshes.push({ path, org: b.tenant_id })
    const next = rotate(b.refresh_token, path === 'auth/refresh' ? 30_000 : 5_000)
    if (!next) return json({ status: 401, body: { code: 'REFRESH_TOKEN_REVOKED' } })
    return json({
      status: 200,
      body: {
        access_token: mint(b.tenant_id),
        refresh_token: next,
        expires_in: 900,
        tenant_id: b.tenant_id,
        tenant_slug: b.tenant_id,
        role: 'member',
      },
    })
  }
  const h = new Headers(init.headers)
  sent.push({
    path,
    method: init.method ?? 'GET',
    org: orgOf(h.get('authorization')?.slice(7)),
    headers: h,
  })
  await gates.get(path)
  if (path.endsWith('/messages')) {
    return new Response('data: hi\n\n', { headers: { 'content-type': 'text/event-stream' } })
  }
  if (init.body instanceof ReadableStream) await new Response(init.body).arrayBuffer()
  return json({ status: 200, body: { ok: true } })
}

function deliver(res: Response): Response {
  for (const raw of res.headers.getSetCookie()) {
    const [pair, ...attrs] = raw.split(';')
    const eq = pair.indexOf('=')
    if (attrs.some((a) => /^\s*max-age=0$/i.test(a))) jar.delete(pair.slice(0, eq))
    else jar.set(pair.slice(0, eq), decodeURIComponent(pair.slice(eq + 1)))
  }
  return res
}

interface Shape {
  method?: 'GET' | 'POST' | 'DELETE'
  /** The organization the page states; undefined: no header. */
  page?: string
  body?: BodyInit
  type?: string
}

function browserRequest(path: string, { method = 'GET', page, body, type }: Shape): NextRequest {
  return new NextRequest(`${APP}${path}`, {
    method,
    body: method === 'POST' ? (body ?? '{}') : undefined,
    headers: {
      cookie: [...jar].map(([k, v]) => `${k}=${encodeURIComponent(v)}`).join('; '),
      origin: APP,
      'x-csrf-token': jar.get('csrf_token') ?? '',
      'content-type': type ?? 'application/json',
      'user-agent': 'test-browser',
      ...(page === undefined ? {} : { [HEADER]: page }),
    },
    ...(body instanceof ReadableStream ? { duplex: 'half' } : {}),
  } as ConstructorParameters<typeof NextRequest>[1])
}

function call(path: string, shape: Shape = {}): Promise<Response> {
  const req = browserRequest(`/api/v1/${path}`, shape)
  const handler = { GET: v1GET, POST: v1POST, DELETE: v1DELETE }[shape.method ?? 'GET']
  return current.request
    .run(req, () => handler(req, { params: Promise.resolve({ path: path.split('/') }) }))
    .then(deliver)
}
function renew(page?: string): Promise<Response> {
  const req = browserRequest('/api/auth/refresh', { method: 'POST', page })
  return current.request.run(req, () => refreshPOST(req)).then(deliver)
}
function switchTo(org: string): Promise<Response> {
  const req = browserRequest('/api/auth/switch-team', {
    method: 'POST',
    body: JSON.stringify({ tenant_id: org, tenant_name: org }),
  })
  return current.request.run(req, () => switchPOST(req)).then(deliver)
}

const setOrgCookie = (id: string) =>
  jar.set('app_tenant', JSON.stringify({ id, slug: id, name: id, role: 'member' }))
const shown = () => (JSON.parse(jar.get('app_tenant') ?? '{}') as { id?: string }).id
const tokenOrg = () => orgOf(jar.get('auth_token'))
const reached = (path: string) =>
  vi.waitFor(() => expect(sent.some((s) => s.path === path)).toBe(true), 10_000)

/** Holds the API's answer on `path` until the returned function runs. */
function hold(path: string): () => void {
  let open!: () => void
  gates.set(path, new Promise<void>((r) => (open = r)))
  return open
}
const later = (seconds: number) => vi.setSystemTime(Date.now() + seconds * 1000)

async function expectRefused(res: Response, path: string) {
  expect(res.status).toBe(409)
  expect(await res.clone().json()).toMatchObject({ code: 'ORGANIZATION_MISMATCH' })
  expect(res.headers.get('cache-control')).toBe('no-store')
  expect(sent.filter((s) => s.path === path)).toEqual([])
}

beforeEach(() => {
  // An hour apart: the pause after a switch (switch-cooldown.ts) is one per
  // process and must not reach into the next test.
  day += 3_600_000
  vi.useFakeTimers({ toFake: ['Date'], now: day })
  resetServerRefreshFlights()
  jar = new Map([
    ['csrf_token', 'c'.repeat(64)],
    ['refresh_bind', 'b'.repeat(64)],
    ['refresh_token', 'R0'],
  ])
  sent = []
  gates = new Map()
  refreshes = []
  sessionEnded = false
  rotated = new Map()
  count = 0
  vi.stubGlobal('fetch', vi.fn(api))
})
afterEach(() => {
  vi.useRealTimers()
  vi.unstubAllGlobals()
})

describe('a request that states its organization', () => {
  it('passes when the token names the same organization, and the header stays here', async () => {
    setOrgCookie(A)
    jar.set('auth_token', mint(A))
    expect((await call('findings', { method: 'POST', page: A })).status).toBe(200)
    expect(sent).toHaveLength(1)
    expect(sent[0].org).toBe(A)
    expect(sent[0].headers.has(HEADER)).toBe(false)
  })

  it('is refused before the API when the token names another organization', async () => {
    setOrgCookie(B)
    jar.set('auth_token', mint(A))
    await expectRefused(await call('findings', { method: 'POST', page: B }), 'findings')
    await expectRefused(await call('findings', { page: B }), 'findings')
    await expectRefused(await call('findings/1', { method: 'DELETE', page: B }), 'findings/1')
  })

  it('is refused when another tab switched between the check in the page and the send', async () => {
    setOrgCookie(A)
    jar.set('auth_token', mint(A))
    expect((await switchTo(B)).status).toBe(200)
    await expectRefused(await call('findings', { method: 'POST', page: A }), 'findings')
    expect([shown(), tokenOrg()]).toEqual([B, B])
  })

  it('cannot choose the organization: any other value is only refused', async () => {
    setOrgCookie(A)
    for (const page of [B, 'not-an-id', A.toUpperCase(), `${A}, ${B}`, 'x'.repeat(4000)]) {
      jar.set('auth_token', mint(A))
      await expectRefused(await call('findings', { method: 'POST', page }), 'findings')
    }
    expect(refreshes).toEqual([])
  })

  it('is not renewed for an organization the page does not state', async () => {
    setOrgCookie(B)
    await expectRefused(await call('findings', { method: 'POST', page: A }), 'findings')
    const res = await renew(A)
    expect(res.status).toBe(409)
    expect(await res.json()).toMatchObject({ error: { code: 'ORGANIZATION_MISMATCH' } })
    expect(refreshes).toEqual([])
    expect(jar.get('refresh_token')).toBe('R0')
    expect(shown()).toBe(B)
  })

  it('covers the streamed upload, whose body is then never read', async () => {
    setOrgCookie(B)
    jar.set('auth_token', mint(A))
    const pull = vi.fn((c: ReadableStreamDefaultController) => {
      c.enqueue(new Uint8Array(1024))
      c.close()
    })
    const body = new ReadableStream({ pull }, { highWaterMark: 0 })
    const type = 'multipart/form-data; boundary=x'
    const res = await call('findings/import', { method: 'POST', page: B, body, type })
    await expectRefused(res, 'findings/import')
    expect(pull).not.toHaveBeenCalled()
  })

  it('covers the event stream', async () => {
    const path = `assistant/conversations/${CONVERSATION}/messages`
    setOrgCookie(B)
    jar.set('auth_token', mint(A))
    await expectRefused(await call(path, { method: 'POST', page: B }), path)
    expect((await renew(B)).status).toBe(200)
    const ok = await call(path, { method: 'POST', page: B })
    expect(ok.headers.get('content-type')).toContain('text/event-stream')
    expect(sent.at(-1)?.org).toBe(B)
  })
})

describe('a request that states nothing', () => {
  it('from a page loaded before the upgrade works as before', async () => {
    setOrgCookie(B)
    jar.set('auth_token', mint(A))
    expect((await call('findings')).status).toBe(200)
    expect(sent[0].org).toBe(A)
    jar.delete('auth_token')
    expect((await call('assets')).status).toBe(200)
    expect(tokenOrg()).toBe(B)
  })

  it('from the account space without an organization works as before', async () => {
    jar.set('auth_token', mint(undefined))
    expect((await call('users/me')).status).toBe(200)
    expect(sent[0].org).toBeUndefined()
  })
})

describe('a session without an open organization', () => {
  it('lets the API answer: such a token opens no organization data', async () => {
    // The organization was closed for this session (removed, suspended): its
    // cookie is gone. The API's TENANT_REQUIRED sends the page to the account space.
    jar.set('auth_token', mint(undefined))
    expect((await call('findings', { page: A })).status).toBe(200)
    expect(sent[0].org).toBeUndefined()
  })
})

describe('a renewal whose answer is slow', () => {
  it('does not bring the old organization back after a switch', async () => {
    // The computer woke up: the page's reads renew the session together. One
    // answers at once, one is slow. Then another tab switches.
    setOrgCookie(A)
    const open = hold('reports/slow')
    const slow = call('reports/slow', { page: A })
    await reached('reports/slow')
    expect((await call('findings', { page: A })).status).toBe(200)
    later(60)
    expect((await switchTo(B)).status).toBe(200)
    later(60)
    open()
    await slow
    expect([shown(), tokenOrg()]).toEqual([B, B])

    const write = await call('findings', { method: 'POST', page: B })
    expect(write.status).toBe(200)
    expect(sent.at(-1)?.org).toBe(B)
    // And the session goes on: the spent refresh token did not come back.
    expect((await renew(B)).status).toBe(200)
    expect(sessionEnded).toBe(false)
  })

  it('does not bring a spent refresh token back after a later renewal', async () => {
    setOrgCookie(A)
    const open = hold('reports/slow')
    const slow = call('reports/slow', { page: A })
    await reached('reports/slow')
    await call('findings', { page: A })
    later(60)
    expect((await renew(A)).status).toBe(200)
    later(60)
    open()
    await slow
    expect((await renew(A)).status).toBe(200)
    expect(sessionEnded).toBe(false)
  })

  it('still stores the renewal when nothing newer happened', async () => {
    setOrgCookie(A)
    expect((await call('findings', { page: A })).status).toBe(200)
    expect([tokenOrg(), jar.get('refresh_token')]).toEqual([A, 'R1'])
  })

  it('after a switch inside the grace: the next request is refused and one renewal mends it', async () => {
    setOrgCookie(A)
    const open = hold('reports/slow')
    const slow = call('reports/slow', { page: A })
    await reached('reports/slow')
    later(2)
    expect((await switchTo(B)).status).toBe(200)
    open()
    await slow
    expect([shown(), tokenOrg()]).toEqual([B, A])
    await expectRefused(await call('findings', { method: 'POST', page: B }), 'findings')

    const before = refreshes.length
    expect((await renew(B)).status).toBe(200)
    expect(refreshes.length - before).toBe(1)
    expect([shown(), tokenOrg()]).toEqual([B, B])
    expect((await call('findings', { method: 'POST', page: B })).status).toBe(200)
    expect(sent.at(-1)?.org).toBe(B)
    expect(sessionEnded).toBe(false)
  })
})

describe('two tabs at once', () => {
  it('two switches crossing each other never run a request in the other organization', async () => {
    setOrgCookie(A)
    jar.set('auth_token', mint(A))
    await Promise.all([switchTo(B), switchTo(A)])
    // The script of the first tab writes the organization cookie last.
    setOrgCookie(B)
    const page = shown()!
    const res = await call('findings', { method: 'POST', page })
    if (res.status === 409) expect((await renew(page)).status).toBe(200)
    expect((await call('findings', { method: 'POST', page })).status).toBe(200)
    expect(sent.every((s) => s.org === page)).toBe(true)
    expect(sessionEnded).toBe(false)
  })
})

describe('two people on one web server', () => {
  const upload = () =>
    call('findings/import', {
      method: 'POST',
      page: A,
      body: new ReadableStream({
        start(c) {
          c.enqueue(new Uint8Array(8))
          c.close()
        },
      }),
      type: 'multipart/form-data; boundary=x',
    })

  it("one person's switch does not hold back another person's renewal", async () => {
    setOrgCookie(A)
    jar.set('auth_token', mint(A))
    expect((await switchTo(B)).status).toBe(200)

    // Another browser, a moment later: its access token has run out.
    jar = new Map([
      ['csrf_token', 'd'.repeat(64)],
      ['refresh_bind', 'e'.repeat(64)],
      ['refresh_token', 'Bob0'],
    ])
    setOrgCookie(A)
    later(1)
    expect((await upload()).status).toBe(200)
    expect(sent.at(-1)).toMatchObject({ path: 'findings/import', org: A })
    expect(refreshes.at(-1)).toEqual({ path: 'auth/refresh', org: A })
  })

  it('a request that still carries the token of the switch does not present it again', async () => {
    setOrgCookie(A)
    const before = new Map(jar)
    expect((await switchTo(B)).status).toBe(200)
    const after = jar
    jar = before
    later(1)
    const asked = refreshes.length
    await upload()
    expect(refreshes).toHaveLength(asked)
    expect(sessionEnded).toBe(false)
    jar = after
    expect((await renew(B)).status).toBe(200)
  })
})
