/**
 * A sign-in that must still pick an organization keeps the page it was for, so
 * an AI application's connection request survives the picker.
 */
import { describe, expect, it, vi } from 'vitest'

import { landingHref } from './continue-href'

vi.mock('next/headers', () => ({ cookies: async () => ({ get: () => undefined }) }))

describe('landingHref with several organizations', () => {
  const choose = { kind: 'choose' } as const

  it.each([
    [
      '/oauth/authorize?client_id=a&state=s',
      '/select-tenant?next=%2Foauth%2Fauthorize%3Fclient_id%3Da%26state%3Ds',
    ],
    ['/invitations', '/invitations'],
    ['/', '/select-tenant'],
    [null, '/select-tenant'],
    ['https://evil.example/oauth/authorize', '/select-tenant'],
    ['//evil.example', '/select-tenant'],
    ['/select-tenant', '/select-tenant'],
  ])('next=%s', (next, to) => {
    expect(landingHref(choose, next)).toBe(to)
  })
})
