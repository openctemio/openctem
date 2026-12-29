/** A new role that allows nothing is refused with the reason, before anything is sent. */
import { beforeEach, describe, expect, it, vi } from 'vitest'
import { render, screen, waitFor } from '@testing-library/react'
import userEvent from '@testing-library/user-event'

import { CreateRoleSheet } from '../create-role-sheet'

const createRole = vi.hoisted(() => vi.fn().mockResolvedValue(undefined))
vi.mock('@/features/access-control', async (orig) => ({
  ...(await orig<typeof import('@/features/access-control')>()),
  useCreateRole: () => ({ createRole, isCreating: false }),
  useTenantPermissionModules: () => ({ modules: [], isLoading: false }),
}))
vi.mock('../../lib/authz-reference', async (orig) => ({
  ...(await orig<typeof import('../../lib/authz-reference')>()),
  useAuthzReference: () => ({ reference: undefined }),
}))
vi.mock('sonner', () => ({ toast: { success: vi.fn(), error: vi.fn() } }))

globalThis.ResizeObserver ??= class {
  observe() {}
  unobserve() {}
  disconnect() {}
}

describe('CreateRoleSheet', () => {
  beforeEach(() => createRole.mockClear())

  it('does not create a role that allows nothing, and says what is missing', async () => {
    const user = userEvent.setup()
    render(<CreateRoleSheet open onOpenChange={vi.fn()} />)
    await user.type(screen.getByLabelText(/Role name/), 'Night shift')
    await user.click(screen.getByRole('button', { name: 'Create role' }))
    expect(await screen.findByRole('alert')).toHaveTextContent(
      'This role allows nothing yet. Choose at least one permission.'
    )
    expect(createRole).not.toHaveBeenCalled()
  })

  it('says the name is missing', async () => {
    const user = userEvent.setup()
    render(<CreateRoleSheet open onOpenChange={vi.fn()} />)
    await user.click(screen.getByRole('button', { name: 'Create role' }))
    expect(await screen.findByRole('alert')).toHaveTextContent('Enter a role name')
    expect(createRole).not.toHaveBeenCalled()
  })

  it('creates a role that only gives full data access', async () => {
    const user = userEvent.setup()
    render(<CreateRoleSheet open onOpenChange={vi.fn()} />)
    await user.type(screen.getByLabelText(/Role name/), 'Sees all')
    await user.click(screen.getByRole('switch', { name: 'Full data access' }))
    await user.click(screen.getByRole('button', { name: 'Create role' }))
    await waitFor(() => expect(createRole).toHaveBeenCalledTimes(1))
  })
})
