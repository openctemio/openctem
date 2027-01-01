/** The web server carries the known-browser cookie between browser and API. */
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest'

const jar = new Map<string, { value: string; opts?: Record<string, unknown> }>()
vi.mock('next/headers', () => ({
  cookies: vi.fn(async () => ({
    get: (k: string) => (jar.has(k) ? { value: jar.get(k)!.value } : undefined),
    set: (k: string, v: string, opts?: Record<string, unknown>) => jar.set(k, { value: v, opts }),
    delete: (k: string) => jar.delete(k),
  })),
  headers: vi.fn(async () => new Headers()),
}))
vi.mock('next/navigation', () => ({ redirect: vi.fn() }))
vi.mock('@/lib/api/browser-context-headers', () => ({ browserContextHeaders: async () => ({}) }))

import { MFA_CHALLENGE_COOKIE } from '@/features/auth/lib/oauth-cookies'
import { signInDeviceCookieName } from '@/features/auth/lib/sign-in-device-cookie'

import { loginAction, resetPasswordAction, verifyMfaAction } from './local-auth-actions'

const fetchMock = vi.fn((_url: string, _init?: RequestInit) => Promise.resolve(answer()))
let setCookie: string | undefined
const answer = () =>
  new Response(JSON.stringify({ mfa_required: true, mfa_token: 't', expires_in: 300 }), {
    headers: setCookie ? { 'Set-Cookie': setCookie } : {},
  })
const sentCookie = () => (fetchMock.mock.calls.at(-1)![1]!.headers as Record<string, string>).Cookie

const CALLS = [
  ['the password', () => loginAction({ email: 'ana@example.com', password: 'p' })],
  ['the code', () => verifyMfaAction({ code: '123456' })],
  ['a password reset', () => resetPasswordAction('token', 'Correct-Horse-9')],
] as const

beforeEach(() => {
  jar.clear()
  jar.set(MFA_CHALLENGE_COOKIE, { value: 'challenge' })
  setCookie = undefined
  fetchMock.mockClear()
  vi.stubGlobal('fetch', fetchMock)
})
afterEach(() => {
  vi.unstubAllGlobals()
  vi.unstubAllEnvs()
})

describe.each(CALLS)('known browser, %s', (_name, call) => {
  it('sends the browser cookie to the API', async () => {
    jar.set(signInDeviceCookieName(), { value: 'v1.abc' })
    await call()
    expect(sentCookie()).toBe('sign_in_device=v1.abc; __Host-sign_in_device=v1.abc')
  })

  it('keeps the cookie the API sets', async () => {
    vi.stubEnv('SECURE_COOKIES', 'true')
    setCookie = '__Host-sign_in_device=v1.new; Path=/; HttpOnly; Secure; SameSite=Strict'
    await call()
    expect(jar.get('__Host-sign_in_device')).toMatchObject({
      value: 'v1.new',
      opts: { httpOnly: true, secure: true, sameSite: 'strict', path: '/' },
    })
  })

  it('sends nothing that is not a token', async () => {
    jar.set(signInDeviceCookieName(), { value: 'a; session=b' })
    await call()
    expect(sentCookie()).toBeUndefined()
  })
})
