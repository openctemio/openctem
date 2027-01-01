/**
 * The role drawer counts what the role list counts, and the role drawer,
 * create and edit sheets name features in the reader's language (the search
 * matches the shown name).
 */
import type { ReactNode } from 'react'
import { describe, expect, it, vi } from 'vitest'
import { render, screen } from '@testing-library/react'
import userEvent from '@testing-library/user-event'

import { I18nProvider } from '@/context/i18n-provider'
import { RoleDetailSheet } from '../role-detail-sheet'
import { CreateRoleSheet } from '../create-role-sheet'
import { EditRoleSheet } from '../edit-role-sheet'
import type { Role } from '@/features/access-control'

vi.mock('../../api/use-roles', async (orig) => ({
  ...(await orig<typeof import('../../api/use-roles')>()),
  usePermissionModules: () => ({
    modules: [
      {
        id: 'scope_config',
        name: 'Scope Config',
        permissions: [{ id: 'scope:read', name: 'View scope', view_only: true }],
      },
    ],
    isLoading: false,
  }),
  useRoleMembers: () => ({ members: [], isLoading: false, mutate: vi.fn() }),
  useCreateRole: () => ({ createRole: vi.fn(), isCreating: false }),
  useUpdateRole: () => ({ updateRole: vi.fn(), isUpdating: false }),
}))
vi.mock('@/features/integrations/api/use-tenant-modules', () => ({
  useTenantModules: () => ({ moduleIds: ['scope_config'], isLoading: false }),
}))
vi.mock('../../lib/authz-reference', async (orig) => ({
  ...(await orig<typeof import('../../lib/authz-reference')>()),
  useAuthzReference: () => ({ reference: undefined }),
}))
vi.mock('@/context/tenant-provider', () => ({
  useTenant: () => ({ currentTenant: { slug: 'acme' } }),
}))
vi.mock('@/features/organization', async (orig) => ({
  ...(await orig<typeof import('@/features/organization')>()),
  useMembers: () => ({ members: [], total: 0, isLoading: false, mutate: vi.fn() }),
}))
vi.mock('../add-member-to-role-dialog', () => ({ AddMemberToRoleDialog: () => null }))
vi.mock('../role-template-update', () => ({ RoleTemplateUpdate: () => null }))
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
  is_system: false,
  hierarchy_level: 50,
  // The second one belongs to a feature the catalogue did not send.
  permissions: ['scope:read', 'gone:write'],
  permission_count: 2,
  has_full_data_access: false,
  created_at: '2026-10-01T00:00:00Z',
  updated_at: '2026-10-01T00:00:00Z',
} as unknown as Role

const inVietnamese = (ui: ReactNode) => render(<I18nProvider locale="vi">{ui}</I18nProvider>)

describe('role drawer count', () => {
  it('shows the list total and names what it cannot show', async () => {
    inVietnamese(<RoleDetailSheet role={role} open onOpenChange={vi.fn()} />)
    const stat = (await screen.findByText('Quyền', { selector: 'dt' })).closest(
      '[data-slot="detail-stat"]'
    )
    expect(stat).toHaveTextContent('2')
    expect(screen.getByText('1 quyền thuộc tính năng không có ở đây')).toBeInTheDocument()
  })
})

describe.each([
  ['drawer', () => <RoleDetailSheet role={role} open onOpenChange={vi.fn()} />],
  ['create sheet', () => <CreateRoleSheet open onOpenChange={vi.fn()} />],
  ['edit sheet', () => <EditRoleSheet role={role} open onOpenChange={vi.fn()} />],
])('role %s module names', (_, sheet) => {
  it('shows the Vietnamese name and finds the feature by it', async () => {
    const user = userEvent.setup()
    inVietnamese(sheet())
    expect((await screen.findAllByText('Phạm vi')).length).toBeGreaterThan(0)
    expect(screen.queryByText('Scope Config')).toBeNull()
    await user.type(screen.getByRole('searchbox'), 'phạm vi')
    expect(screen.getAllByText('Phạm vi').length).toBeGreaterThan(0)
  })
})
