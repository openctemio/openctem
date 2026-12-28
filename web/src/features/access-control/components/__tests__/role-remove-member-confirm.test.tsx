import { beforeEach, describe, expect, it, vi } from 'vitest'
import { render, screen, waitFor, within } from '@testing-library/react'
import userEvent from '@testing-library/user-event'

import { RoleDetailSheet } from '../role-detail-sheet'
import type { Role } from '@/features/access-control'

// The shared client (step-up dialog and retry).
const api = vi.hoisted(() => ({ del: vi.fn(), patch: vi.fn() }))
const ready = { members: [{ id: 'mem1', user_id: 'u1' }], isLoading: false }
const memberships = vi.hoisted(() => ({ current: {} as Record<string, unknown> }))
const roleMembers = vi.hoisted(() => ({ error: undefined as unknown, mutate: vi.fn() }))
beforeEach(() => {
  memberships.current = { ...ready, mutate: vi.fn() }
  roleMembers.error = undefined
})
vi.mock('@/lib/api/client', async (orig) => ({
  ...(await orig<typeof import('@/lib/api/client')>()),
  del: api.del,
  patch: api.patch,
}))
vi.mock('@/features/access-control', async (orig) => ({
  ...(await orig<typeof import('@/features/access-control')>()),
  useRoleMembers: () => ({
    error: roleMembers.error,
    members: roleMembers.error
      ? []
      : [
          {
            id: 'm1',
            user_id: 'u1',
            tenant_id: 't1',
            role_id: 'r1',
            assigned_at: '2026-10-01T00:00:00Z',
            name: 'Lan Tran',
            email: 'lan@acme.example',
          },
        ],
    isLoading: false,
    mutate: roleMembers.mutate,
  }),
  useTenantPermissionModules: () => ({ modules: [], isLoading: false }),
}))
vi.mock('@/context/tenant-provider', () => ({
  useTenant: () => ({ currentTenant: { slug: 'acme' } }),
}))
vi.mock('@/features/organization', async (orig) => ({
  ...(await orig<typeof import('@/features/organization')>()),
  useMembers: () => memberships.current,
}))
vi.mock('../add-member-to-role-dialog', () => ({ AddMemberToRoleDialog: () => null }))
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
  permissions: [],
  permission_count: 0,
  member_count: 1,
  created_at: '2026-10-01T00:00:00Z',
  updated_at: '2026-10-01T00:00:00Z',
} as unknown as Role

describe('Role detail: remove a member', () => {
  it('asks first and names the member and the role', async () => {
    api.del.mockResolvedValue(undefined)
    render(<RoleDetailSheet role={role} open onOpenChange={vi.fn()} />)
    await userEvent.click(screen.getByRole('tab', { name: /Members/ }))
    await userEvent.click(screen.getByRole('button', { name: /Actions for Lan Tran/ }))
    await userEvent.click(await screen.findByRole('menuitem', { name: /Remove from role/ }))
    expect(api.del).not.toHaveBeenCalled()
    const dialog = await screen.findByRole('alertdialog')
    expect(dialog).toHaveTextContent('Remove Lan Tran from the role Analyst?')
    await userEvent.click(within(dialog).getByRole('button', { name: 'Remove' }))
    await waitFor(() => expect(api.del).toHaveBeenCalledWith('/api/v1/users/u1/roles/r1'))
  })

  // A team role is the member's role: it changes through the membership
  // (PATCH), never through /users/{id}/roles.
  it('opens on the members when asked to (the delete dialog leads here)', () => {
    const { rerender } = render(
      <RoleDetailSheet role={role} open={false} onOpenChange={vi.fn()} initialTab="members" />
    )
    rerender(<RoleDetailSheet role={role} open onOpenChange={vi.fn()} initialTab="members" />)
    expect(screen.getByRole('tab', { name: /Members/ })).toHaveAttribute('aria-selected', 'true')
  })

  it('changes a team role through the membership, not the roles API', async () => {
    api.del.mockReset()
    api.patch.mockResolvedValue(undefined)
    const admin = { ...role, name: 'Admin', slug: 'admin', is_system: true } as unknown as Role
    render(<RoleDetailSheet role={admin} open onOpenChange={vi.fn()} />)
    await userEvent.click(screen.getByRole('tab', { name: /Members/ }))
    expect(screen.queryByRole('button', { name: /Add member/ })).toBeNull()
    await userEvent.click(screen.getByRole('button', { name: /Actions for Lan Tran/ }))
    await userEvent.click(await screen.findByRole('menuitem', { name: /Change to Member/ }))
    const dialog = await screen.findByRole('alertdialog')
    await userEvent.click(within(dialog).getByRole('button', { name: 'Change' }))
    await waitFor(() =>
      expect(api.patch).toHaveBeenCalledWith('/api/v1/tenants/acme/members/mem1', {
        role: 'member',
      })
    )
    expect(api.del).not.toHaveBeenCalled()
  })

  it('keeps the address in one piece beside its icon', async () => {
    render(<RoleDetailSheet role={role} open onOpenChange={vi.fn()} />)
    await userEvent.click(screen.getByRole('tab', { name: /Members/ }))
    const line = screen.getByText('@acme.example').closest('p')
    expect(line?.children).toHaveLength(2)
    expect(line?.children[1]).toHaveTextContent('lan@acme.example')
  })

  it('offers no way to remove the owner role', async () => {
    const owner = { ...role, name: 'Owner', slug: 'owner', is_system: true } as unknown as Role
    render(<RoleDetailSheet role={owner} open onOpenChange={vi.fn()} />)
    await userEvent.click(screen.getByRole('tab', { name: /Members/ }))
    expect(screen.queryByRole('button', { name: /Add member/ })).toBeNull()
    expect(screen.queryByRole('button', { name: /Actions for Lan Tran/ })).toBeNull()
  })

  const openAdmin = async () => {
    const admin = { ...role, name: 'Admin', slug: 'admin', is_system: true } as unknown as Role
    const view = render(<RoleDetailSheet role={admin} open onOpenChange={vi.fn()} />)
    await userEvent.click(screen.getByRole('tab', { name: /Members/ }))
    const again = () => view.rerender(<RoleDetailSheet role={admin} open onOpenChange={vi.fn()} />)
    return { again }
  }
  const actions = () => screen.getByRole('button', { name: /Actions for Lan Tran/ })

  it('a team role waits for the memberships, in place, and says so', async () => {
    memberships.current = { members: [], isLoading: true, mutate: vi.fn() }
    const { again } = await openAdmin()
    const [button, look] = [actions(), actions().className]
    await userEvent.click(button)
    const item = await screen.findByRole('menuitem', { name: /Change to Member/ })
    expect(item).toHaveAttribute('aria-disabled', 'true')
    expect(item).toHaveTextContent('Loading members…')
    await userEvent.keyboard('{Escape}')

    memberships.current = { ...ready, mutate: vi.fn() }
    again()
    expect(actions()).toBe(button)
    expect(button.className).toBe(look)
    await userEvent.click(button)
    await userEvent.click(await screen.findByRole('menuitem', { name: /Change to Member/ }))
    expect(await screen.findByRole('alertdialog')).toHaveTextContent('Change Lan Tran from Admin')
  })

  it('memberships that did not load: an error with a retry, below the list', async () => {
    const mutate = vi.fn()
    memberships.current = {
      members: [],
      isLoading: false,
      error: new Error('no answer yet'),
      mutate,
    }
    await openAdmin()
    const alert = screen.getByRole('alert')
    expect(
      screen.getByText('Lan Tran').compareDocumentPosition(alert) & Node.DOCUMENT_POSITION_FOLLOWING
    ).toBeTruthy()
    await userEvent.click(within(alert).getByRole('button', { name: /Retry|Try again/ }))
    expect(mutate).toHaveBeenCalledTimes(1)
    await userEvent.click(actions())
    const item = await screen.findByRole('menuitem', { name: /Change to Member/ })
    expect(item).toHaveAttribute('aria-disabled', 'true')
    expect(item).toHaveTextContent('Could not load members')
  })

  it('a person without a membership here is sent to the Members page', async () => {
    memberships.current = { members: [], isLoading: false, mutate: vi.fn() }
    await openAdmin()
    await userEvent.click(actions())
    expect(await screen.findByRole('menuitem', { name: /Change to Member/ })).toHaveTextContent(
      'Change this role on the Members page'
    )
  })

  it('a person beyond the people that load is told so', async () => {
    memberships.current = {
      members: [{ id: 'mem9', user_id: 'u9' }],
      total: 501,
      isLoading: false,
      mutate: vi.fn(),
    }
    await openAdmin()
    await userEvent.click(actions())
    expect(await screen.findByRole('menuitem', { name: /Change to Member/ })).toHaveTextContent(
      'This list stops at 1. Change this role on the Members page'
    )
  })

  it('members of the role that did not load are not shown as nobody', async () => {
    roleMembers.error = new Error('no answer yet')
    await openAdmin()
    expect(screen.queryByText('No members with this role')).toBeNull()
    await userEvent.click(
      within(screen.getByRole('alert')).getByRole('button', { name: /Retry|Try again/ })
    )
    expect(roleMembers.mutate).toHaveBeenCalled()
  })
})
