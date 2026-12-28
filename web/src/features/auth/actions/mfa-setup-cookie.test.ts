/** The setup token of a sign-in enrollment stays in an httpOnly cookie. */
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest'

const jar = new Map<string, { value: string; opts?: Record<string, unknown> }>()
const set = (k: string, v: string, opts?: Record<string, unknown>) =>
  opts?.maxAge === 0 ? jar.delete(k) : jar.set(k, { value: v, opts })
vi.mock('next/headers', () => ({
  cookies: vi.fn(async () => ({
    get: (k: string) => (jar.has(k) ? { value: jar.get(k)!.value } : undefined),
    set: vi.fn((k: string, v: string, opts?: Record<string, unknown>) => {
      written.push([k, v, opts])
      set(k, v, opts)
    }),
    delete: (k: string) => jar.delete(k),
  })),
  headers: vi.fn(async () => new Headers()),
}))
vi.mock('next/navigation', () => ({ redirect: vi.fn() }))
vi.mock('@/lib/api/browser-context-headers', () => ({ browserContextHeaders: async () => ({}) }))

import { MFA_CHALLENGE_COOKIE } from '@/features/auth/lib/oauth-cookies'
import { mfaSetupCookieName } from '@/features/auth/lib/mfa-setup-cookie'

import {
  cancelMfaAction,
  confirmMfaEnrollmentAction,
  startMfaEnrollmentAction,
} from './local-auth-actions'

const written: [string, string, Record<string, unknown> | undefined][] = []
const fetchMock = vi.fn()
const json = (body: unknown, status = 200) =>
  new Response(JSON.stringify(body), { status, headers: { 'Content-Type': 'application/json' } })
const sent = () => JSON.parse(String(fetchMock.mock.calls.at(-1)![1].body))

beforeEach(() => {
  jar.clear()
  written.length = 0
  fetchMock.mockReset()
  vi.stubGlobal('fetch', fetchMock)
  jar.set(MFA_CHALLENGE_COOKIE, { value: 'challenge-1' })
  fetchMock.mockImplementation(async () =>
    json({ secret: 'JBSWY3DPEHPK3PXP', otpauth_uri: 'otpauth://totp/x', setup_token: 'tok-1' })
  )
})
afterEach(() => {
  vi.unstubAllGlobals()
  vi.unstubAllEnvs()
})

describe('setup token of an enrollment at sign-in', () => {
  it('is kept in the browser cookie and never handed to the page', async () => {
    const res = await startMfaEnrollmentAction()
    expect(res).toEqual({
      success: true,
      secret: 'JBSWY3DPEHPK3PXP',
      otpauthUri: 'otpauth://totp/x',
    })
    expect(sent()).toEqual({ mfa_token: 'challenge-1' })
    expect(jar.get(mfaSetupCookieName())).toMatchObject({
      value: 'tok-1',
      opts: { httpOnly: true, sameSite: 'strict', maxAge: 900, path: '/' },
    })
  })

  it('goes back to the API at the next start, also after "Back to sign in"', async () => {
    await startMfaEnrollmentAction()
    await cancelMfaAction()
    jar.set(MFA_CHALLENGE_COOKIE, { value: 'challenge-2' })
    await startMfaEnrollmentAction()
    expect(sent()).toEqual({ mfa_token: 'challenge-2', setup_token: 'tok-1' })
  })

  it('is pinned to this origin with secure cookies', async () => {
    vi.stubEnv('SECURE_COOKIES', 'true')
    await startMfaEnrollmentAction()
    expect(jar.get('__Host-mfa_setup')).toMatchObject({ opts: { secure: true, path: '/' } })
    vi.stubEnv('SECURE_COOKIES', 'false')
    expect(mfaSetupCookieName()).toBe('mfa_setup')
  })

  it('is not sent or kept when it is not a token', async () => {
    jar.set(mfaSetupCookieName(), { value: 'x'.repeat(129) })
    fetchMock.mockImplementation(async () =>
      json({ secret: 'A', otpauth_uri: 'otpauth://totp/x', setup_token: 'y'.repeat(129) })
    )
    await startMfaEnrollmentAction()
    expect(sent()).toEqual({ mfa_token: 'challenge-1' })
    expect(written.filter(([k]) => k === mfaSetupCookieName())).toEqual([])
  })

  it('survives a wrong code and goes when the setup is confirmed', async () => {
    await startMfaEnrollmentAction()
    fetchMock.mockImplementation(async () => json({ code: 'MFA_CODE_INVALID', message: 'm' }, 401))
    await confirmMfaEnrollmentAction('000000')
    expect(jar.has(mfaSetupCookieName())).toBe(true)
    fetchMock.mockImplementation(async () =>
      json({
        token_type: 'Bearer',
        expires_in: 900,
        user: { id: 'u1', email: 'ana@example.com', name: 'Ana' },
        tenants: [],
        recovery_codes: ['aaaaa-bbbbb'],
        refresh_token: 'rt',
      })
    )
    expect((await confirmMfaEnrollmentAction('123456')).success).toBe(true)
    expect(jar.has(mfaSetupCookieName())).toBe(false)
  })
})
