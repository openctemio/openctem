import { describe, expect, it } from 'vitest'

import {
  permissionKind,
  permissionKindById,
  viewOnlyPermissionIds,
  writeActionPermissionIds,
} from '../permission-kind'
import type { PermissionModule } from '../../types'

const mod = (perms: { id: string; view_only?: boolean }[]): PermissionModule => ({
  id: 'm',
  name: 'M',
  description: '',
  icon: '',
  display_order: 1,
  is_active: true,
  permissions: perms.map((p) => ({
    module_id: 'm',
    name: p.id,
    description: '',
    is_active: true,
    ...p,
  })),
})

describe('permission kind', () => {
  it('reads come from the API classification only, never from the name', () => {
    expect(permissionKind({ id: 'findings:read', view_only: true })).toBe('read')
    // Named like a read, but the API says it is not view-only: a change.
    expect(permissionKind({ id: 'scans:secret_store:read', view_only: false })).toBe('write')
    expect(permissionKind({ id: 'findings:approve', view_only: false })).toBe('write')
    expect(permissionKind({ id: 'findings:evidence:reveal' })).toBe('write')
    expect(permissionKind({ id: 'findings:delete', view_only: false })).toBe('delete')
  })

  it('All read holds no permission the API does not mark view-only', () => {
    const modules = [
      mod([
        { id: 'findings:read', view_only: true },
        { id: 'findings:approve', view_only: false },
        { id: 'findings:fix_apply' },
        { id: 'scans:secret_store:read', view_only: false },
      ]),
    ]
    expect(viewOnlyPermissionIds(modules)).toEqual(['findings:read'])
    expect(writeActionPermissionIds(modules)).toEqual([])
    const kindOf = permissionKindById(modules)
    expect(kindOf('findings:read')).toBe('read')
    expect(kindOf('unknown:read')).toBe('write')
  })
})
