/**
 * "All read" in the role editor selects only the permissions the API marks
 * view-only. Before, it matched permission names: approve, fix-apply,
 * evidence reveal and role assignment do not end in "write", so one click
 * gave an analyst role all of them and counted them as reads.
 */
import { describe, expect, it, vi } from 'vitest'
import { render, screen, waitFor } from '@testing-library/react'
import userEvent from '@testing-library/user-event'

import { EditRoleSheet } from '../edit-role-sheet'
import type { PermissionModule, Role } from '@/features/access-control'

const updateRole = vi.hoisted(() => vi.fn().mockResolvedValue(undefined))
const perm = (id: string, viewOnly?: boolean) => ({
  id,
  module_id: id.split(':')[0],
  name: id,
  description: '',
  is_active: true,
  ...(viewOnly === undefined ? {} : { view_only: viewOnly }),
})
const modules: PermissionModule[] = [
  {
    id: 'findings',
    name: 'Findings',
    description: '',
    icon: '',
    display_order: 1,
    is_active: true,
    permissions: [
      perm('findings:read', true),
      perm('findings:approve', false),
      perm('findings:fix_apply', false),
      perm('findings:evidence:reveal', false),
      perm('findings:write', false),
      // A permission the API sent no classification for is not a read.
      perm('findings:legacy_thing'),
    ],
  },
  {
    id: 'team',
    name: 'Team',
    description: '',
    icon: '',
    display_order: 2,
    is_active: true,
    permissions: [perm('team:members:read', true), perm('team:roles:assign', false)],
  },
]
vi.mock('@/features/access-control', async (orig) => ({
  ...(await orig<typeof import('@/features/access-control')>()),
  useUpdateRole: () => ({ updateRole, isUpdating: false }),
  useTenantPermissionModules: () => ({ modules, isLoading: false }),
}))
vi.mock('sonner', () => ({ toast: { success: vi.fn(), error: vi.fn() } }))

globalThis.ResizeObserver ??= class {
  observe() {}
  unobserve() {}
  disconnect() {}
}

const role = {
  id: 'r1',
  name: 'Analyst',
  slug: 'analyst',
  description: '',
  is_system: false,
  hierarchy_level: 50,
  has_full_data_access: false,
  permissions: [],
  permission_count: 0,
  created_at: '2026-10-01T00:00:00Z',
  updated_at: '2026-10-01T00:00:00Z',
} as unknown as Role

describe('EditRoleSheet All read', () => {
  it('selects only the view-only permissions', async () => {
    const user = userEvent.setup()
    render(<EditRoleSheet role={role} open onOpenChange={vi.fn()} />)
    await user.click(screen.getByRole('button', { name: 'All read' }))
    await user.click(screen.getByRole('button', { name: 'Save changes' }))
    const widen = screen.queryByRole('button', { name: 'Save and widen role' })
    if (widen) await user.click(widen)
    await waitFor(() => expect(updateRole).toHaveBeenCalled())
    const sent = JSON.stringify(updateRole.mock.calls[0])
    expect(sent).toContain('findings:read')
    expect(sent).toContain('team:members:read')
    for (const acting of [
      'findings:approve',
      'findings:fix_apply',
      'findings:evidence:reveal',
      'findings:write',
      'findings:legacy_thing',
      'team:roles:assign',
    ]) {
      expect(sent).not.toContain(`"${acting}"`)
    }
  })
})
