import { afterEach, describe, expect, it, vi } from 'vitest'

vi.mock('next/navigation', () => ({ redirect: vi.fn() }))
const jar = new Map<string, string>()
vi.mock('next/headers', () => ({
  cookies: vi.fn(async () => ({
    get: vi.fn((name: string) => (jar.has(name) ? { value: jar.get(name) } : undefined)),
    set: vi.fn(),
    delete: vi.fn(),
  })),
  headers: vi.fn(async () => new Headers()),
}))
vi.mock('@/lib/cookies-server', () => ({
  setServerCookie: vi.fn(),
  removeServerCookie: vi.fn(async () => undefined),
}))

import { MFA_CHALLENGE_COOKIE } from '@/features/auth/lib/oauth-cookies'
import { confirmMfaEnrollmentAction, loginAction, verifyMfaAction } from './local-auth-actions'

const password = () => loginAction({ email: 'qa@example.com', password: 'Correct-Horse-9' })
const STEPS = [
  ['the password', password],
  ['the code', () => verifyMfaAction({ code: '123456' })],
  ['the first code of a new authenticator', () => confirmMfaEnrollmentAction('123456')],
] as const

const page = (status: number) => async () => new Response('<html>Bad gateway</html>', { status })
const refusal = (status: number, code: string) => async () => Response.json({ code }, { status })
const OUTAGES: [string, () => Promise<Response>][] = [
  ['a refused connection', () => Promise.reject(new TypeError('fetch failed'))],
  ['no answer in time', () => Promise.reject(new DOMException('timed out', 'TimeoutError'))],
  ['502', page(502)],
  ['503', page(503)],
  ['504', page(504)],
  ['a 503 of the API itself', refusal(503, 'SERVICE_UNAVAILABLE')],
]
const REFUSALS: [string, () => Promise<Response>][] = [
  ['INVALID_CREDENTIALS', refusal(401, 'INVALID_CREDENTIALS')],
  ['ACCOUNT_LOCKED', refusal(403, 'ACCOUNT_LOCKED')],
  ['MFA_CODE_INVALID', refusal(401, 'MFA_CODE_INVALID')],
  ['MFA_UNAVAILABLE', refusal(503, 'MFA_UNAVAILABLE')],
]

describe.each(STEPS)('signing in, %s', (_step, send) => {
  afterEach(() => {
    jar.clear()
    vi.unstubAllGlobals()
  })

  it.each(OUTAGES)('%s: the service is not available', async (_name, answer) => {
    jar.set(MFA_CHALLENGE_COOKIE, 'challenge')
    vi.stubGlobal('fetch', vi.fn(answer))
    expect(await send()).toMatchObject({ success: false, code: 'SERVICE_UNAVAILABLE' })
  })

  it.each(REFUSALS)('%s stays what it is', async (code, answer) => {
    jar.set(MFA_CHALLENGE_COOKIE, 'challenge')
    vi.stubGlobal('fetch', vi.fn(answer))
    expect(await send()).toMatchObject({ success: false, code })
  })

  it('gives up on an API that does not answer', async () => {
    jar.set(MFA_CHALLENGE_COOKIE, 'challenge')
    const fetch = vi.fn((_url: string, _init?: RequestInit) => page(502)())
    vi.stubGlobal('fetch', fetch)
    await send()
    expect(fetch.mock.calls[0][1]?.signal).toBeInstanceOf(AbortSignal)
  })
})

describe('signing in, opening the organization', () => {
  afterEach(() => vi.unstubAllGlobals())

  it('says that the service is not available when the API goes away after the password', async () => {
    const accepted = {
      refresh_token: 'refresh-abc',
      token_type: 'Bearer',
      expires_in: 900,
      user: { id: 'u1', email: 'qa@example.com', name: 'QA' },
      tenants: [{ id: 't1', slug: 'example', name: 'Example', role: 'member' }],
    }
    const fetch = vi.fn(page(503))
    fetch.mockResolvedValueOnce(Response.json(accepted))
    vi.stubGlobal('fetch', fetch)
    expect(await password()).toMatchObject({ success: false, code: 'SERVICE_UNAVAILABLE' })
    expect(fetch.mock.calls.length).toBeGreaterThan(1)
  })
})
