/** Where the sign-in page sends somebody who already has a session. */
import { beforeEach, describe, expect, it, vi } from 'vitest'

import { env } from '@/lib/env'

const jar = new Map<string, string>()
vi.mock('next/headers', () => ({
  cookies: async () => ({
    get: (n: string) => (jar.has(n) ? { name: n, value: jar.get(n) } : undefined),
  }),
}))
vi.mock('next/navigation', () => ({
  redirect: (to: string) => {
    throw new Error(`redirect ${to}`)
  },
}))
vi.mock('@/lib/legal-settings', () => ({ legalSettings: async () => null }))
vi.mock('@/lib/auth-providers-settings', () => ({ authProvidersSettings: async () => null }))
vi.mock('@/lib/legal', () => ({ legalConfig: () => ({}) }))
vi.mock('@/features/auth/components/login-form', () => ({ LoginForm: () => null }))
vi.mock('@/features/auth/components/login-header', () => ({ LoginHeader: () => null }))
vi.mock('@/features/auth/components/legal-notice', () => ({ LegalNotice: () => null }))
vi.mock('@/features/auth/components/sign-up-prompt', () => ({ SignUpPrompt: () => null }))

import SignIn from '../page'

const open = (returnTo?: string) => SignIn({ searchParams: Promise.resolve({ returnTo }) })

describe('sign-in page with a session that has not chosen an organization', () => {
  beforeEach(() => {
    jar.clear()
    jar.set(env.auth.refreshCookieName, 'aa.bb.cc')
    jar.set(env.cookies.pendingTenants, '[{"id":"1"},{"id":"2"}]')
  })

  it('goes back to the invitation', async () => {
    await expect(open('/invitations')).rejects.toThrow('redirect /invitations')
  })
  it('goes to the picker for any other page', async () => {
    await expect(open()).rejects.toThrow(/^redirect \/select-tenant$/)
    await expect(open('//evil.example/invitations')).rejects.toThrow(/^redirect \/select-tenant$/)
    await expect(open('https://evil.example/')).rejects.toThrow(/^redirect \/select-tenant$/)
  })
  // An AI application sent the person here: the picker must give its request back.
  it('keeps the page that was asked for through the picker', async () => {
    await expect(open('/oauth/authorize?client_id=a&state=s')).rejects.toThrow(
      /^redirect \/select-tenant\?next=%2Foauth%2Fauthorize%3Fclient_id%3Da%26state%3Ds$/
    )
  })
})

describe('sign-in page with a session in an organization', () => {
  beforeEach(() => {
    jar.clear()
    jar.set(env.auth.refreshCookieName, 'aa.bb.cc')
    jar.set(env.cookies.tenant, '{"id":"1"}')
  })

  it('opens the page that was asked for', async () => {
    await expect(open('/findings?q=a%2Fb')).rejects.toThrow(/^redirect \/findings\?q=a%2Fb$/)
  })

  // "Sign in again" keeps the session until the provider has confirmed the
  // person, so the page must open while they are signed in.
  it('opens the form for signing in again, for that alone', async () => {
    const again = (reauth?: string) =>
      SignIn({ searchParams: Promise.resolve({ redirect: '/findings', org: 'acme', reauth }) })
    await expect(again('1')).resolves.toBeTruthy()
    await expect(again('yes')).rejects.toThrow('redirect /findings')
    await expect(again()).rejects.toThrow('redirect /findings')
  })

  it.each([
    '/..//other.example/x',
    '/%2e%2e//other.example/x',
    '/findings/..//other.example/x',
    '/login/..//other.example/x',
  ])('opens the start page for %j', async (returnTo) => {
    await expect(open(returnTo)).rejects.toThrow(/^redirect \/$/)
  })
})
