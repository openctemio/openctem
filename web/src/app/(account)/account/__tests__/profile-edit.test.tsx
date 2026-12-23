/**
 * Profile (R6, R9): rows are read first; Edit opens one field in its row; no
 * page-wide save bar; no created or updated dates; Delete account stands last
 * in its own card.
 */
import { describe, it, expect, vi, beforeEach } from 'vitest'
import { render, screen, waitFor } from '@testing-library/react'
import userEvent from '@testing-library/user-event'

const h = vi.hoisted(() => ({
  profile: {
    id: 'u1',
    email: 'an.nguyen@example.com',
    name: 'An Nguyen',
    phone: '',
    email_verified: true,
    auth_provider: 'local',
    created_at: '2026-01-02T00:00:00Z',
    updated_at: '2026-02-03T00:00:00Z',
  } as Record<string, unknown>,
  update: vi.fn(),
}))
vi.mock('sonner', () => ({ toast: { success: vi.fn(), error: vi.fn() } }))
vi.mock('next/navigation', () => ({
  useRouter: () => ({ push: vi.fn(), replace: vi.fn(), prefetch: vi.fn() }),
}))
vi.mock('@/features/account', async (orig) => ({
  ...(await orig<object>()),
  useProfile: () => ({ profile: h.profile, isLoading: false, isError: false, mutate: vi.fn() }),
  useUpdateProfile: () => ({ updateProfile: h.update, isUpdating: false }),
}))
vi.mock('@/features/account/components/delete-account-card', () => ({
  DeleteAccountCard: () => <section data-testid="delete-account">Delete account</section>,
}))

import ProfilePage from '../page'

describe('Profile page', () => {
  beforeEach(() => vi.clearAllMocks())

  it('reads first, with no save bar and no created or updated dates', () => {
    render(<ProfilePage />)
    expect(screen.getByText('An Nguyen')).toBeInTheDocument()
    expect(screen.getByText('an.nguyen@example.com')).toBeInTheDocument()
    expect(screen.getByText('Verified')).toBeInTheDocument()
    expect(screen.queryByRole('textbox')).toBeNull()
    expect(document.querySelector('[data-slot="settings-save-bar"]')).toBeNull()
    expect(screen.queryByText(/Created|Last updated/)).toBeNull()
  })

  it('has no phone yet: says so and offers Add', () => {
    render(<ProfilePage />)
    expect(screen.getByRole('button', { name: 'Add Phone number' })).toBeInTheDocument()
  })

  it('saves a new name from its row and sends only that field', async () => {
    h.update.mockResolvedValue({ ...h.profile, name: 'Binh Tran' })
    render(<ProfilePage />)
    await userEvent.click(screen.getByRole('button', { name: 'Edit Full name' }))
    const input = screen.getByRole('textbox', { name: 'Full name' })
    await userEvent.clear(input)
    await userEvent.type(input, 'Binh Tran{Enter}')
    await waitFor(() => expect(h.update).toHaveBeenCalledWith({ name: 'Binh Tran' }))
  })

  it('keeps the field open with the reason when the save fails', async () => {
    h.update.mockRejectedValue(new Error('Could not update the profile'))
    render(<ProfilePage />)
    await userEvent.click(screen.getByRole('button', { name: 'Edit Full name' }))
    await userEvent.type(screen.getByRole('textbox', { name: 'Full name' }), 'x{Enter}')
    expect(await screen.findByRole('alert')).toHaveTextContent('Could not update the profile')
    expect(screen.getByRole('textbox', { name: 'Full name' })).toBeInTheDocument()
  })

  it('stands Delete account last, in its own card', () => {
    render(<ProfilePage />)
    const del = screen.getByTestId('delete-account')
    const groups = document.querySelectorAll('[data-slot="settings-group"]')
    expect(groups.length).toBeGreaterThan(0)
    expect(
      del.compareDocumentPosition(groups[groups.length - 1]) & Node.DOCUMENT_POSITION_PRECEDING
    ).toBeTruthy()
  })

  it('keeps the name and phone editable for an identity-provider account: the server keeps the edit', () => {
    h.profile = { ...h.profile, auth_provider: 'google' }
    render(<ProfilePage />)
    expect(screen.getByRole('button', { name: 'Edit Full name' })).toBeInTheDocument()
    expect(screen.getByRole('button', { name: 'Add Phone number' })).toBeInTheDocument()
    h.profile = { ...h.profile, auth_provider: 'local' }
  })
})
