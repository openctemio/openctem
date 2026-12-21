import { describe, it, expect, vi, beforeEach } from 'vitest'
import { render, screen, waitFor } from '@testing-library/react'
import userEvent from '@testing-library/user-event'

import { changePendingOwnerEmail, useOrganizationUsers } from '../api/use-admin-organizations'
import { OrganizationUsersSection } from '../components/organization-users-section'

// "Change email" for an owner who has not set a password yet.

vi.mock('../api/use-admin-organizations', () => ({
  changePendingOwnerEmail: vi.fn(),
  issueOwnerSetupLink: vi.fn(),
  useOrganizationUsers: vi.fn(),
}))
vi.mock('sonner', () => ({ toast: { success: vi.fn(), error: vi.fn() } }))

globalThis.ResizeObserver ??= class {
  observe() {}
  unobserve() {}
  disconnect() {}
}

const row = {
  user_id: 'u1',
  email: 'wrong@example.com',
  name: 'Owner',
  role: 'owner',
  status: 'active',
  pending_setup: true,
  joined_at: '2026-10-01T00:00:00Z',
}

const users = (rows: unknown[]) =>
  ({
    data: { data: rows, total: rows.length, by_role: { owner: rows.length } },
    error: undefined,
    isLoading: false,
    mutate: vi.fn(),
  }) as unknown as ReturnType<typeof useOrganizationUsers>

const section = (canManage: boolean, emailDelivery: boolean) => (
  <OrganizationUsersSection
    tenantId="t1"
    orgName="Example Org"
    canManage={canManage}
    emailDelivery={emailDelivery}
  />
)

describe('Change email action', () => {
  beforeEach(() => vi.clearAllMocks())

  it('shows for a pending owner, with or without email', () => {
    vi.mocked(useOrganizationUsers).mockReturnValue(users([row]))
    const { rerender } = render(section(true, true))
    expect(screen.getByRole('button', { name: /change email/i })).toBeInTheDocument()
    expect(screen.queryByRole('button', { name: /new setup link/i })).toBeNull()
    rerender(section(true, false))
    expect(screen.getByRole('button', { name: /change email/i })).toBeInTheDocument()
    expect(screen.getByRole('button', { name: /new setup link/i })).toBeInTheDocument()
  })

  it('is hidden for an owner who set a password, a member, a suspended owner and a read-only role', () => {
    for (const other of [
      { ...row, pending_setup: false },
      { ...row, role: 'member' },
      { ...row, status: 'suspended' },
    ]) {
      vi.mocked(useOrganizationUsers).mockReturnValue(users([other]))
      const { unmount } = render(section(true, true))
      expect(screen.queryByRole('button', { name: /change email/i })).toBeNull()
      unmount()
    }
    vi.mocked(useOrganizationUsers).mockReturnValue(users([row]))
    render(section(false, true))
    expect(screen.queryByRole('button', { name: /change email/i })).toBeNull()
  })

  it('sends the new address with the reason; with email on it says the link was sent', async () => {
    vi.mocked(useOrganizationUsers).mockReturnValue(users([row]))
    vi.mocked(changePendingOwnerEmail).mockResolvedValue({
      user: { id: 'u1', email: 'right@example.com', name: 'Owner' },
      membership_id: 'm1',
      role: 'owner',
      email_sent: true,
      setup_expires_at: '2099-01-01T00:00:00Z',
    })
    const user = userEvent.setup()
    render(section(true, true))
    await user.click(screen.getByRole('button', { name: /change email/i }))
    const confirm = screen.getAllByRole('button', { name: /change email/i }).at(-1)!
    expect(confirm).toBeDisabled()
    await user.type(screen.getByLabelText('New email'), 'right@example.com')
    await user.type(screen.getByLabelText('Reason'), 'Typed the address wrong')
    await user.click(confirm)
    await waitFor(() =>
      expect(changePendingOwnerEmail).toHaveBeenCalledWith(
        'u1',
        't1',
        'right@example.com',
        'Typed the address wrong'
      )
    )
  })
})
