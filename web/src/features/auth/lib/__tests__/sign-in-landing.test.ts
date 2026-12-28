/**
 * Where a social sign-in lands (sign-in-landing.ts, continue-href.ts): from
 * the memberships, never from a refusal, and never off-site.
 */
import { describe, expect, it, vi } from 'vitest'

vi.mock('next/headers', () => ({ cookies: vi.fn() }))

import { continueHref, landingHref } from '../continue-href'
import {
  landingFor,
  pendingTenantsFor,
  pendingTenantsFromSignIn,
  type MembershipRow,
} from '../sign-in-landing'

const ORG = '0b1e2c3d-0000-4000-8000-000000000001'

function row(over: Partial<MembershipRow> = {}): MembershipRow {
  return { id: ORG, slug: 'acme', name: 'Acme', role: 'member', ...over }
}

describe('landingFor', () => {
  it('no membership: the account space', () => {
    expect(landingFor([])).toEqual({ kind: 'account' })
  })
  it('only blocked memberships: the account space', () => {
    expect(landingFor([row({ blocked_reason: 'suspended' })])).toEqual({ kind: 'account' })
  })
  it('one organization it can open: that one', () => {
    expect(landingFor([row(), row({ id: 'x', blocked_reason: 'expired' })])).toEqual({
      kind: 'one',
      row: row(),
    })
  })
  it('several: the picker, with the open ones only', () => {
    const got = landingFor([row(), row({ id: 'b' }), row({ id: 'c', blocked_reason: 'suspended' })])
    expect(got.kind).toBe('choose')
    expect(got.kind === 'choose' && got.open.map((r) => r.id)).toEqual([ORG, 'b'])
  })
})

// Organization single sign-on names the organization the person signed in to.
describe('landingFor with the organization signed in to', () => {
  const rows = [row(), row({ id: 'b', slug: 'globex' })]
  it('opens it instead of asking which one', () => {
    expect(landingFor(rows, 'globex')).toEqual({ kind: 'one', row: rows[1] })
  })
  it("an organization that is not the person's, or cannot be opened, changes nothing", () => {
    expect(landingFor(rows, 'initech').kind).toBe('choose')
    const blocked = [...rows, row({ id: 'c', slug: 'hooli', blocked_reason: 'suspended' })]
    expect(landingFor(blocked, 'hooli').kind).toBe('choose')
    expect(landingFor([], 'acme')).toEqual({ kind: 'account' })
  })
  it('travels to /auth/continue beside the page asked for', () => {
    expect(continueHref('/', 'acme')).toBe('/auth/continue?org=acme')
    expect(continueHref('/findings?x=1', 'acme')).toBe(
      '/auth/continue?next=%2Ffindings%3Fx%3D1&org=acme'
    )
    expect(continueHref('//evil.example', 'a&next=//evil.example')).toBe(
      '/auth/continue?org=a%26next%3D%2F%2Fevil.example'
    )
  })
})

describe('pendingTenantsFor', () => {
  // The picker offered a suspended organization like the others; choosing it
  // only led back to the suspension page. The list keeps the mark.
  it('marks an organization the platform suspended, and only that one', () => {
    const got = pendingTenantsFor([
      row({ admission: 'open' }),
      row({ id: 'b', admission: 'ORGANIZATION_SUSPENDED' }),
      row({ id: 'c', admission: 'MFA_ENROLLMENT_REQUIRED' }),
    ])
    expect(got.map((o) => [o.id, 'organization_suspended' in o])).toEqual([
      [row().id, false],
      ['b', true],
      ['c', false],
    ])
    // An owner's organization that waits for its deletion keeps the date.
    const due = '2027-01-01T00:00:00Z'
    expect(
      pendingTenantsFor([row({ admission: 'ORGANIZATION_SUSPENDED', deletion_due_at: due })])[0]
    ).toMatchObject({ organization_suspended: true, deletion_due_at: due })
    // Nothing but what the picker shows goes into the cookie.
    expect(Object.keys(got[0]).sort()).toEqual(['id', 'name', 'role', 'slug'])
  })
})

// UX-389: right after sign-in the picker left the suspended organization
// out (4), and listed it marked after "Open another organization" (5).
describe('pendingTenantsFromSignIn', () => {
  const open = [
    { id: 'a', slug: 'a', name: 'A', role: 'owner' },
    { id: 'b', slug: 'b', name: 'B', role: 'member' },
  ]

  it('lists a suspended organization too, marked, after the ones that open', () => {
    const got = pendingTenantsFromSignIn(open, [
      { id: 's', slug: 's', name: 'S', role: 'member', organization_suspended: true },
    ])
    expect(got).toEqual([
      ...open,
      { id: 's', slug: 's', name: 'S', role: 'member', organization_suspended: true },
    ])
  })

  it('is the list the picker gets when it is opened later', () => {
    const later = pendingTenantsFor([
      row({ id: 'a', slug: 'a', name: 'A', role: 'owner', admission: 'open' }),
      row({ id: 'b', slug: 'b', name: 'B', role: 'member', admission: 'open' }),
      row({ id: 's', slug: 's', name: 'S', role: 'member', admission: 'ORGANIZATION_SUSPENDED' }),
    ])
    const atSignIn = pendingTenantsFromSignIn(open, [
      { id: 's', slug: 's', name: 'S', role: 'member', organization_suspended: true },
    ])
    expect(atSignIn).toEqual(later)
  })

  it('keeps the date of a deletion the owner can still cancel', () => {
    const waiting = {
      id: 's',
      slug: 's',
      name: 'S',
      role: 'owner',
      organization_suspended: true as const,
      deletion_due_at: '2027-01-01T00:00:00Z',
    }
    expect(pendingTenantsFromSignIn(open, [waiting])).toEqual([...open, waiting])
  })

  it('does not list a suspended or ended membership, and carries nothing else', () => {
    const got = pendingTenantsFromSignIn(
      [{ ...open[0], deletion_due_at: '2027-01-01T00:00:00Z' } as (typeof open)[number]],
      [{ id: 'm', slug: 'm', name: 'M', role: 'member' }]
    )
    expect(got).toEqual([open[0]])
    expect(pendingTenantsFromSignIn(open, undefined)).toEqual(open)
  })
})

describe('landingHref', () => {
  it('a new account with no organization lands on /account/organizations, not on the dashboard', () => {
    expect(landingHref({ kind: 'account' }, '/')).toBe('/account/organizations')
    expect(landingHref({ kind: 'account' }, '/findings')).toBe('/account/organizations')
  })
  it('an invited person without an organization goes back to the invitation', () => {
    expect(landingHref({ kind: 'account' }, '/invitations')).toBe('/invitations')
    expect(landingHref({ kind: 'account' }, '/account/security/')).toBe('/account/security/')
    expect(landingHref({ kind: 'account' }, '/invitations/x')).toBe('/account/organizations')
  })
  it('an invited person in several organizations goes to the invitation, not to the picker', () => {
    expect(landingHref({ kind: 'choose' }, '/invitations')).toBe('/invitations')
    expect(landingHref({ kind: 'choose' }, '/findings')).toBe('/select-tenant')
    expect(landingHref({ kind: 'choose' }, '//evil.example/invitations')).toBe('/select-tenant')
  })
  it('refused by its one organization: the account space names the reason and the organization', () => {
    expect(
      landingHref({ kind: 'account', refusal: { code: 'SSO_REQUIRED', slug: 'acme' } }, '/')
    ).toBe('/account/organizations?notice=sso_required&org=acme')
    expect(
      landingHref(
        { kind: 'account', refusal: { code: 'OWN_SIGN_IN_REQUIRED', slug: 'acme' } },
        '/findings'
      )
    ).toBe('/account/organizations?notice=own_sign_in_required&org=acme')
    // An unknown code: the plain account space; the page asked for still wins
    // when an account session may open it.
    expect(landingHref({ kind: 'account', refusal: { code: 'NEW', slug: 'acme' } }, '/')).toBe(
      '/account/organizations'
    )
    expect(
      landingHref(
        { kind: 'account', refusal: { code: 'SSO_REQUIRED', slug: 'acme' } },
        '/account/security'
      )
    ).toBe('/account/security')
  })
  it('an organization that requires 2FA opens its setup, then the organization', () => {
    expect(landingHref({ kind: 'two_factor', tenantId: ORG }, '/findings')).toBe(
      `/two-factor-setup?next=%2Ffindings&org=${ORG}`
    )
  })
  it('an existing member lands where they were going', () => {
    expect(landingHref({ kind: 'organization', tenantId: ORG }, '/findings?x=1')).toBe(
      '/findings?x=1'
    )
  })
  it('several organizations: the picker', () => {
    expect(landingHref({ kind: 'choose' }, '/')).toBe('/select-tenant')
  })
  it('a session that could not start: /account/organizations says so instead of looping', () => {
    expect(landingHref({ kind: 'unavailable' }, '/')).toBe('/account/organizations?start_failed=1')
  })
  it('a dead session: sign in', () => {
    expect(landingHref({ kind: 'signed_out' }, '/findings')).toBe('/login')
  })
  it.each(['//evil.example', 'https://evil.example/', 'javascript:alert(1)', '/\\evil.example'])(
    'never redirects off-site: %j',
    (bad) => {
      expect(landingHref({ kind: 'organization', tenantId: ORG }, bad)).toBe('/')
      expect(continueHref(bad)).toBe('/auth/continue')
    }
  )
})
