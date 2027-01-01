/**
 * @vitest-environment node
 *
 * The setup token cookie goes to the API only on the calls that start or finish
 * an authenticator setup, and the cookie the API sets comes back to the browser.
 */
import { afterEach, beforeEach, expect, it, vi } from 'vitest'
import { cookies } from 'next/headers'
import { NextRequest } from 'next/server'

import { POST } from '@/app/api/v1/[...path]/route'
import { mfaSetupCookieName } from '@/features/auth/lib/mfa-setup-cookie'

const APP = 'https://app.example.test'
const b64 = (o: object) => Buffer.from(JSON.stringify(o)).toString('base64url')
const token = `${b64({ alg: 'HS256' })}.${b64({ exp: Math.floor(Date.now() / 1000) + 600 })}.sig`
const fetchMock = vi.fn()

beforeEach(() => {
  const values: Record<string, string> = {
    auth_token: token,
    refresh_token: 'rt',
    csrf_token: 'c1',
    [mfaSetupCookieName()]: 'tok-1',
  }
  vi.mocked(cookies).mockImplementation(
    async () =>
      ({
        get: (name: string) => (name in values ? { name, value: values[name] } : undefined),
        set: vi.fn(),
        delete: vi.fn(),
      }) as unknown as Awaited<ReturnType<typeof cookies>>
  )
  vi.stubGlobal('fetch', fetchMock)
  fetchMock.mockReset()
  fetchMock.mockImplementation(
    async () =>
      new Response('{}', {
        status: 200,
        headers: {
          'content-type': 'application/json',
          'set-cookie': `${mfaSetupCookieName()}=tok-2; Path=/; HttpOnly; SameSite=Strict`,
        },
      })
  )
})
afterEach(() => vi.unstubAllGlobals())

const call = (path: string) =>
  POST(
    new NextRequest(`${APP}/api/v1/${path}`, {
      method: 'POST',
      body: '{}',
      headers: { origin: APP, cookie: 'csrf_token=c1', 'x-csrf-token': 'c1' },
    }),
    { params: Promise.resolve({ path: path.split('/') }) }
  )
const sentCookie = () => (fetchMock.mock.calls[0][1].headers as Headers).get('Cookie') ?? ''

const DRAFT = 'organization/settings/sso/drafts/01a2cf2a-0090-73d0-9771-30ab0effbb71'

it.each([
  'users/me/2fa/setup',
  'me/2fa/replacement/start',
  // The first code from the new authenticator is checked against the secret
  // this browser was shown.
  'me/2fa/replacement/complete',
  `${DRAFT}/turn-on`,
])('goes to %s', async (path) => {
  const res = await call(path)
  expect(sentCookie()).toContain(`${mfaSetupCookieName()}=tok-1`)
  expect(res.headers.getSetCookie().join()).toContain(`${mfaSetupCookieName()}=tok-2`)
})

it.each(['users/me/2fa/enable', 'findings', 'organization/settings/sso/drafts', `${DRAFT}/tests`])(
  'does not go to %s',
  async (path) => {
    await call(path)
    expect(sentCookie()).toContain('refresh_token=rt')
    expect(sentCookie()).not.toContain('mfa_setup')
  }
)
