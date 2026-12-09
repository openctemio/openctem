import { describe, expect, it } from 'vitest'

import { parseSnapshot, sessionSummaryFromToken, snapshotFromSummary } from '../session-claims'

function b64url(value: unknown): string {
  return btoa(String.fromCharCode(...new TextEncoder().encode(JSON.stringify(value))))
    .replace(/\+/g, '-')
    .replace(/\//g, '_')
    .replace(/=+$/, '')
}

function token(claims: Record<string, unknown>): string {
  return `${b64url({ alg: 'HS256' })}.${b64url(claims)}.sig`
}

const NOW = 1_800_000_000_000

describe('sessionSummaryFromToken', () => {
  it('reads the user claims and the seconds left', () => {
    const summary = sessionSummaryFromToken(
      token({
        sub: 'u1',
        email: 'a@example.com',
        name: 'Nguyễn Văn A',
        given_name: 'A',
        family_name: 'Nguyễn',
        roles: ['user'],
        permissions: ['assets:read'],
        tenant_id: 't1',
        role: 'admin',
        exp: NOW / 1000 + 600,
      }),
      NOW
    )
    expect(summary).toEqual({
      expires_in: 600,
      user: {
        id: 'u1',
        email: 'a@example.com',
        name: 'Nguyễn Văn A',
        firstName: 'A',
        lastName: 'Nguyễn',
        avatar: undefined,
        roles: ['user'],
        permissions: ['assets:read'],
        tenantId: 't1',
        tenantRole: 'admin',
      },
    })
  })

  it('is null for a value that is not a JWT or has no expiry', () => {
    expect(sessionSummaryFromToken('opaque', NOW)).toBeNull()
    expect(sessionSummaryFromToken(token({ sub: 'u1' }), NOW)).toBeNull()
    expect(sessionSummaryFromToken('a.%%%.c', NOW)).toBeNull()
  })

  it('never contains the token', () => {
    const t = token({ sub: 'u1', exp: NOW / 1000 + 60 })
    expect(JSON.stringify(sessionSummaryFromToken(t, NOW))).not.toContain(t)
  })
})

describe('snapshotFromSummary / parseSnapshot', () => {
  const user = { id: 'u1', email: 'a@example.com', roles: [] }

  it('turns the seconds left into an expiry on the browser clock', () => {
    expect(snapshotFromSummary({ expires_in: 60, user }, NOW)).toEqual({
      expiresAt: NOW + 60_000,
      user,
    })
  })

  it('refuses malformed values', () => {
    expect(snapshotFromSummary(null)).toBeNull()
    expect(snapshotFromSummary({ expires_in: 'x', user })).toBeNull()
    expect(snapshotFromSummary({ expires_in: 60, user: { id: 1 } })).toBeNull()
    expect(parseSnapshot({ expiresAt: NOW })).toBeNull()
    expect(parseSnapshot({ expiresAt: NOW, user })).toEqual({ expiresAt: NOW, user })
  })
})
