/**
 * What a service account may be given in its drawer. The API decides; these
 * lists only leave out what it always refuses, so nobody picks a role or team
 * that cannot be added.
 */

import type { Group } from '@/features/access-control/types/group.types'
import type { Role } from '@/features/access-control/types/role.types'

/**
 * The built-in roles a service account may hold; the others are for people. By
 * id, as the API decides it: an id is the same in every installation and stays
 * when a role gets another key or name.
 */
const BUILT_IN_FOR_ACCOUNTS: readonly string[] = [
  '00000000-0000-0000-0000-000000000004', // Viewer
  '00000000-0000-0000-0000-000000000011', // Remediator
]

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
      (!r.is_system || BUILT_IN_FOR_ACCOUNTS.includes(r.id)) &&
      (r.permissions ?? []).every(giverHas)
  )
}

/** The teams to offer: not joined yet, and not one that sees every asset. */
export function offeredTeams(teams: readonly Group[], joined: ReadonlySet<string>): Group[] {
  return teams.filter((g) => !joined.has(g.id) && g.access?.scope_mode !== 'all_assets')
}
