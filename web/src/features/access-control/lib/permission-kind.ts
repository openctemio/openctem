/**
 * What a permission lets its holder do, as the role editor and the role
 * sheet show and count it. "Read" comes from the API's own classification
 * (`view_only`), never from the permission's name: approve, fix-apply,
 * reveal and people-management permissions do not end in "write" but act.
 * A permission without the classification counts as a change (fail closed).
 */

import { PRIVILEGED_PERMISSIONS } from '@/lib/permissions/constants'
import type { Permission, PermissionModule } from '../types'
import { AI_MANAGEMENT_PERMISSIONS } from './ai-permissions'

export type PermissionKind = 'read' | 'write' | 'delete'

const DELETE_ACTIONS = new Set(['delete', 'remove'])

/** Actions the "All write" quick action selects (unchanged set). */
const WRITE_ACTIONS = new Set([
  'write',
  'create',
  'update',
  'manage',
  'assign',
  'trigger',
  'cancel',
  'schedule',
  'invite',
  'bulk',
  'export',
])

const actionOf = (id: string) => id.split(':').pop() ?? ''

export function permissionKind(p: Pick<Permission, 'id' | 'view_only'>): PermissionKind {
  if (p.view_only === true) return 'read'
  return DELETE_ACTIONS.has(actionOf(p.id)) ? 'delete' : 'write'
}

/** What no bulk button ticks: it is chosen one by one. */
const oneByOne = (id: string) =>
  AI_MANAGEMENT_PERMISSIONS.includes(id) || PRIVILEGED_PERMISSIONS.includes(id)

/** The permissions "All read" selects: those the API marks view-only. */
export function viewOnlyPermissionIds(modules: PermissionModule[]): string[] {
  return modules.flatMap((m) =>
    m.permissions.filter((p) => p.view_only === true && !oneByOne(p.id)).map((p) => p.id)
  )
}

/** The permissions "All write" selects: the plain change actions. */
export function writeActionPermissionIds(modules: PermissionModule[]): string[] {
  return modules.flatMap((m) =>
    m.permissions
      .filter(
        (p) => p.view_only !== true && WRITE_ACTIONS.has(actionOf(p.id)) && !oneByOne(p.id)
      )
      .map((p) => p.id)
  )
}

/** The kind of a permission id, looked up in the modules (fail closed). */
export function permissionKindById(modules: PermissionModule[]): (id: string) => PermissionKind {
  const byId = new Map(modules.flatMap((m) => m.permissions.map((p) => [p.id, p] as const)))
  return (id) => permissionKind(byId.get(id) ?? { id })
}
