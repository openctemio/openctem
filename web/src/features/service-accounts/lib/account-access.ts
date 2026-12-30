/**
 * What a service account may be given in its drawer. The API decides; these
 * lists only leave out what it always refuses, so nobody picks a role or team
 * that cannot be added.
 */

import { roleDisplayName } from '@/features/access-control/lib/system-role'
import type { Group } from '@/features/access-control/types/group.types'
import type { Role } from '@/features/access-control/types/role.types'

type TFn = (key: string, fallback: string) => string

/** The built-in roles a service account may hold; the others are for people. */
const BUILT_IN_FOR_ACCOUNTS: readonly string[] = ['viewer', 'fixer']

/** The built-in roles by id: the account list names its roles by id and name only. */
const BUILT_IN_SLUG: Record<string, string> = {
  '00000000-0000-0000-0000-000000000001': 'owner',
  '00000000-0000-0000-0000-000000000002': 'admin',
  '00000000-0000-0000-0000-000000000003': 'member',
  '00000000-0000-0000-0000-000000000004': 'viewer',
  '00000000-0000-0000-0000-000000000011': 'fixer',
  '00000000-0000-0000-0000-000000000012': 'fix_lead',
}

/** The roles to offer: accepted for an account, not held yet, and with no right the giver lacks. */
export function offeredRoles(
  roles: readonly Role[],
  held: ReadonlySet<string>,
  giverHas: (permission: string) => boolean
): Role[] {
  return roles.filter(
    (r) =>
      !held.has(r.id) &&
      !r.has_full_data_access &&
      (!r.is_system || BUILT_IN_FOR_ACCOUNTS.includes(r.slug)) &&
      (r.permissions ?? []).every(giverHas)
  )
}

/** The teams to offer: not joined yet, and not one that sees every asset. */
export function offeredTeams(teams: readonly Group[], joined: ReadonlySet<string>): Group[] {
  return teams.filter((g) => !joined.has(g.id) && g.access?.scope_mode !== 'all_assets')
}

/** The name of a role an account holds: a built-in one in the console language. */
export function heldRoleName(t: TFn, role: { id: string; name: string }): string {
  const slug = BUILT_IN_SLUG[role.id]
  return roleDisplayName(t, { name: role.name, slug, is_system: slug !== undefined })
}
