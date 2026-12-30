import { describe, expect, it } from 'vitest'

import type { Role } from '@/features/access-control/types/role.types'

import { offeredRoles } from '../account-access'

const builtIn = (n: string, slug: string) =>
  ({
    id: `00000000-0000-0000-0000-0000000000${n}`,
    slug,
    name: slug,
    is_system: true,
    has_full_data_access: false,
    permissions: ['findings:read'],
  }) as unknown as Role

describe('the built-in roles offered to a service account', () => {
  it.each([
    ['fixer', 'fix_lead'],
    ['remediator', 'remediation_lead'],
  ])('are Viewer and Remediator, also when the API calls them %s and %s', (own, lead) => {
    const roles = [
      builtIn('03', 'member'),
      builtIn('04', 'viewer'),
      builtIn('11', own),
      builtIn('12', lead),
    ]
    expect(offeredRoles(roles, new Set(), () => true).map((r) => r.slug)).toEqual(['viewer', own])
  })
})
