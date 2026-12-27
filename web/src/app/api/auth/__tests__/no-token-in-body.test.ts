/**
 * @vitest-environment node
 *
 * The session tokens stay in httpOnly cookies: no auth route handler puts an
 * access or refresh token in its JSON body, where page scripts could read it.
 * The refresh answers with the session summary only (user claims and expiry).
 *
 * Runtime checks for the handlers that mint tokens (refresh, switch-team),
 * and a source check over every auth route handler (src/app/api/auth and
 * src/app/auth, which holds the sign-in and SSO callbacks).
 */
import fs from 'node:fs'
import path from 'node:path'

import { beforeEach, describe, expect, it, vi } from 'vitest'
import { NextRequest } from 'next/server'

const mocks = vi.hoisted(() => ({
  cookies: new Map<string, string>(),
  account: vi.fn(),
  refreshOnce: vi.fn(),
}))

vi.mock('next/headers', () => ({
  cookies: async () => ({
    get: (name: string) =>
      mocks.cookies.has(name) ? { name, value: mocks.cookies.get(name) } : undefined,
    set: vi.fn(),
    delete: vi.fn(),
  }),
  headers: async () => new Headers({ 'user-agent': 'vitest' }),
}))
vi.mock('@/lib/server-auth-cookies', async (orig) => ({
  ...(await orig<typeof import('@/lib/server-auth-cookies')>()),
  csrfRejection: () => null,
}))
vi.mock('@/features/auth/lib/account-session', () => ({ requestAccountToken: mocks.account }))
vi.mock('@/lib/server-refresh', () => ({
  refreshSessionOnce: mocks.refreshOnce,
  noteRefreshTokenSpent: vi.fn(),
}))

import { env } from '@/lib/env'
import { POST as refresh } from '../refresh/route'
import { POST as switchTeam } from '../switch-team/route'

function b64url(value: unknown): string {
  return Buffer.from(JSON.stringify(value)).toString('base64url')
}

/** A JWT-shaped access token (the signature is not checked by the web). */
function accessToken(claims: Record<string, unknown> = {}): string {
  const exp = Math.floor(Date.now() / 1000) + 900
  return [
    b64url({ alg: 'HS256', typ: 'JWT' }),
    b64url({ sub: 'u1', email: 'person@example.com', exp, tenant_role: 'member', ...claims }),
    'signature-part',
  ].join('.')
}

const TOKEN_KEY = /access_?token|refresh_?token|id_?token/i

async function expectNoToken(res: Response, ...secrets: string[]) {
  const text = await res.text()
  expect(text).not.toMatch(TOKEN_KEY)
  for (const secret of secrets) expect(text).not.toContain(secret)
}

function post(url: string, body?: unknown) {
  return new NextRequest(url, {
    method: 'POST',
    body: body === undefined ? undefined : JSON.stringify(body),
  })
}

beforeEach(() => {
  mocks.cookies.clear()
  mocks.account.mockReset()
  mocks.refreshOnce.mockReset()
  vi.unstubAllGlobals()
})

describe('POST /api/auth/refresh body', () => {
  it('without an organization: the session summary, no token', async () => {
    const at = accessToken({ name: 'Person' })
    mocks.cookies.set(env.auth.refreshCookieName, 'rt-old')
    mocks.account.mockResolvedValue({
      ok: true,
      accessToken: at,
      refreshToken: 'rt-new',
      expiresIn: 900,
    })

    const res = await refresh(post('http://localhost/api/auth/refresh'))

    expect(res.status).toBe(200)
    // The token still reaches the browser, as an httpOnly cookie.
    expect(res.cookies.get(env.auth.cookieName)?.value).toBe(at)
    expect(res.cookies.get(env.auth.cookieName)?.httpOnly).toBe(true)
    const body = await res.clone().json()
    expect(body.data.session.user).toMatchObject({ id: 'u1', email: 'person@example.com' })
    expect(body.data.session.expires_in).toBeGreaterThan(0)
    await expectNoToken(res, at, 'rt-new', 'rt-old')
  })

  it('in an organization: the session summary, no token', async () => {
    const at = accessToken({ tenant_id: 't1' })
    mocks.cookies.set(env.auth.refreshCookieName, 'rt-old')
    mocks.cookies.set(
      env.cookies.tenant,
      JSON.stringify({ id: 't1', slug: 'acme', role: 'member' })
    )
    mocks.refreshOnce.mockResolvedValue({
      ok: true,
      accessToken: at,
      refreshToken: 'rt-new',
      expiresIn: 900,
      tenantId: 't1',
      tenantSlug: 'acme',
      role: 'member',
    })

    const res = await refresh(post('http://localhost/api/auth/refresh'))

    expect(res.status).toBe(200)
    expect(res.cookies.get(env.auth.cookieName)?.value).toBe(at)
    const body = await res.clone().json()
    expect(body.data.session.user).toMatchObject({ id: 'u1', tenantId: 't1', tenantRole: 'member' })
    await expectNoToken(res, at, 'rt-new', 'rt-old')
  })
})

describe('POST /api/auth/switch-team body', () => {
  it('answers the organization, no token', async () => {
    const at = accessToken({ tenant_id: 't2' })
    mocks.cookies.set(env.auth.refreshCookieName, 'rt-old')
    vi.stubGlobal(
      'fetch',
      vi.fn(
        async () =>
          new Response(
            JSON.stringify({
              access_token: at,
              refresh_token: 'rt-new',
              expires_in: 900,
              tenant_id: 't2',
              tenant_slug: 'beta',
              role: 'member',
            }),
            { status: 200, headers: { 'content-type': 'application/json' } }
          )
      )
    )

    const res = await switchTeam(
      post('https://app.example.com/api/auth/switch-team', { tenant_id: 't2' })
    )

    expect(res.status).toBe(200)
    expect(res.cookies.get(env.auth.cookieName)?.value).toBe(at)
    await expectNoToken(res, at, 'rt-new', 'rt-old')
  })
})

describe('auth route handlers (source)', () => {
  const APP = path.resolve(__dirname, '../../..')
  const roots = [path.join(APP, 'api/auth'), path.join(APP, 'auth')]

  function routeFiles(dir: string): string[] {
    if (!fs.existsSync(dir)) return []
    return fs.readdirSync(dir, { withFileTypes: true }).flatMap((e) => {
      const p = path.join(dir, e.name)
      if (e.isDirectory()) return routeFiles(p)
      return e.name === 'route.ts' ? [p] : []
    })
  }

  /** The argument text of every `.json(` call (a response body). */
  function jsonBodies(src: string): string[] {
    const out: string[] = []
    const re = /\.json\(/g
    let m: RegExpExecArray | null
    while ((m = re.exec(src))) {
      let depth = 1
      let i = m.index + m[0].length
      const start = i
      for (; i < src.length && depth > 0; i++) {
        if (src[i] === '(') depth++
        else if (src[i] === ')') depth--
      }
      out.push(src.slice(start, i - 1))
    }
    return out
  }

  const files = roots.flatMap(routeFiles)

  it('finds the sign-in, SSO, refresh and switch handlers', () => {
    expect(files.length).toBeGreaterThanOrEqual(5)
  })

  it.each(files.map((f) => [path.relative(APP, f), f]))(
    '%s puts no token in a JSON body',
    (_, file) => {
      const src = fs.readFileSync(file, 'utf8')
      for (const body of jsonBodies(src)) {
        // A token as a property, written out or shorthand.
        expect(body).not.toMatch(/['"]?(access|refresh|id)_?[tT]oken['"]?\s*:/)
        expect(body).not.toMatch(/[{,]\s*(access|refresh|id)_?[tT]oken\s*[,}]/)
      }
    }
  )
})
