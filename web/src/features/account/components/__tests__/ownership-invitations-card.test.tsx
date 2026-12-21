import { describe, it, expect, vi, beforeEach } from 'vitest'
import { render, screen, waitFor } from '@testing-library/react'
import userEvent from '@testing-library/user-event'
import { toast } from 'sonner'

import {
  acceptOwnershipInvitation,
  declineOwnershipInvitation,
  useOwnershipInvitations,
} from '../../api/use-ownership-invitations'
import { OwnershipInvitationsCard } from '../ownership-invitations-card'

vi.mock('../../api/use-ownership-invitations', () => ({
  useOwnershipInvitations: vi.fn(),
  acceptOwnershipInvitation: vi.fn(),
  declineOwnershipInvitation: vi.fn(),
}))
vi.mock('sonner', () => ({ toast: { success: vi.fn(), error: vi.fn() } }))
const nav = vi.hoisted(() => ({ select: vi.fn(), go: vi.fn(), assign: vi.fn() }))
vi.mock('@/features/auth/actions/local-auth-actions', () => ({
  selectTenantAction: nav.select,
}))
vi.mock('@/lib/session-navigation', () => ({ navigateAfterSessionChange: nav.go }))

const INV = {
  id: 'i1',
  organization_id: 't1',
  organization_name: 'Acme Corp',
  organization_slug: 'acme-corp',
  invited_at: '2026-11-01T00:00:00Z',
  expires_at: '2099-01-01T00:00:00Z',
}

function listing(invitations: (typeof INV)[]) {
  return {
    invitations,
    error: undefined,
    isLoading: false,
    mutate: vi.fn(),
  } as unknown as ReturnType<typeof useOwnershipInvitations>
}

describe('OwnershipInvitationsCard', () => {
  beforeEach(() => {
    vi.clearAllMocks()
    nav.select.mockResolvedValue({ success: true })
    Object.defineProperty(window, 'location', {
      configurable: true,
      value: { ...window.location, assign: nav.assign, reload: vi.fn() },
    })
  })

  it('renders nothing on My account when no invitation waits', () => {
    vi.mocked(useOwnershipInvitations).mockReturnValue(listing([]))
    const { container } = render(<OwnershipInvitationsCard hideWhenEmpty />)
    expect(container).toBeEmptyDOMElement()
  })

  it('accepts an invitation', async () => {
    vi.mocked(useOwnershipInvitations).mockReturnValue(listing([INV]))
    vi.mocked(acceptOwnershipInvitation).mockResolvedValue({ organization_id: 't1' })
    const user = userEvent.setup()
    render(<OwnershipInvitationsCard />)
    expect(screen.getByText('Acme Corp')).toBeInTheDocument()
    await user.click(screen.getByRole('button', { name: /accept and become owner/i }))
    await waitFor(() => expect(acceptOwnershipInvitation).toHaveBeenCalledWith('i1'))
    // Opened with the account session, whether or not a tenant list holds it.
    await waitFor(() => expect(nav.select).toHaveBeenCalledWith('t1'))
    await waitFor(() => expect(nav.go).toHaveBeenCalledWith('/', { replace: true }))
  })

  it('an accepted row says so and offers Open, not Accept and Decline again', async () => {
    vi.mocked(useOwnershipInvitations).mockReturnValue(listing([INV]))
    vi.mocked(acceptOwnershipInvitation).mockResolvedValue({ organization_id: 't1' })
    const user = userEvent.setup()
    const { rerender } = render(<OwnershipInvitationsCard />)
    await user.click(screen.getByRole('button', { name: /accept and become owner/i }))
    expect(await screen.findByText('You own this organization')).toBeInTheDocument()
    expect(screen.queryByRole('button', { name: /accept and become owner/i })).toBeNull()
    expect(screen.queryByRole('button', { name: /^decline$/i })).toBeNull()
    // The list refreshes without the answered invitation: the row stays.
    vi.mocked(useOwnershipInvitations).mockReturnValue(listing([]))
    rerender(<OwnershipInvitationsCard />)
    expect(screen.getByText('Acme Corp')).toBeInTheDocument()
    // Open asks again for the organization (it may not have opened at once).
    nav.select.mockClear()
    await user.click(screen.getByRole('button', { name: 'Open Acme Corp' }))
    await waitFor(() => expect(nav.select).toHaveBeenCalledWith('t1'))
    // Every row accepted: nothing is waiting any more.
    expect(screen.getByText('Organizations you own')).toBeInTheDocument()
    expect(screen.queryByText(/waiting for you/i)).toBeNull()
  })

  async function acceptThenOpen(refusal: Record<string, unknown>) {
    vi.mocked(useOwnershipInvitations).mockReturnValue(listing([INV]))
    vi.mocked(acceptOwnershipInvitation).mockResolvedValue({ organization_id: 't1' })
    const user = userEvent.setup()
    render(<OwnershipInvitationsCard />)
    await user.click(screen.getByRole('button', { name: /accept and become owner/i }))
    await screen.findByText('You own this organization')
    nav.select.mockResolvedValue(refusal)
    nav.go.mockClear()
    await user.click(screen.getByRole('button', { name: 'Open Acme Corp' }))
    await waitFor(() => expect(nav.select).toHaveBeenCalledTimes(2))
  }

  it('Open that the organization refuses says why instead of doing nothing', async () => {
    await acceptThenOpen({ success: false, code: 'SOMETHING_ELSE', status: 500 })
    await waitFor(() => expect(toast.error).toHaveBeenCalled())
    expect(String(vi.mocked(toast.error).mock.calls.at(-1)?.[0])).toContain(
      'Could not open Acme Corp'
    )
    expect(nav.go).not.toHaveBeenCalled()
    // Open stays available to try again.
    expect(screen.getByRole('button', { name: 'Open Acme Corp' })).toBeEnabled()
  })

  it('Open that needs two-factor goes to its setup for that organization', async () => {
    await acceptThenOpen({ success: false, code: 'MFA_ENROLLMENT_REQUIRED', status: 403 })
    await waitFor(() => expect(nav.assign).toHaveBeenCalled())
    const href = String(nav.assign.mock.calls[0][0])
    expect(href).toContain('/two-factor-setup')
    expect(href).toContain('org=t1')
  })

  it('Open with an expired session goes to sign in', async () => {
    await acceptThenOpen({ success: false, code: 'SESSION_EXPIRED' })
    await waitFor(() => expect(nav.go).toHaveBeenCalledWith('/login', { replace: true }))
    expect(toast.error).toHaveBeenCalled()
  })

  it('a refused accept keeps Accept and Decline', async () => {
    vi.mocked(useOwnershipInvitations).mockReturnValue(listing([INV]))
    vi.mocked(acceptOwnershipInvitation).mockRejectedValue(new Error('refused'))
    const user = userEvent.setup()
    render(<OwnershipInvitationsCard />)
    await user.click(screen.getByRole('button', { name: /accept and become owner/i }))
    await waitFor(() => expect(acceptOwnershipInvitation).toHaveBeenCalled())
    expect(screen.queryByText('You own this organization')).toBeNull()
    expect(screen.getByRole('button', { name: /accept and become owner/i })).toBeInTheDocument()
  })

  it('declines after confirmation', async () => {
    vi.mocked(useOwnershipInvitations).mockReturnValue(listing([INV]))
    vi.mocked(declineOwnershipInvitation).mockResolvedValue(undefined)
    const user = userEvent.setup()
    render(<OwnershipInvitationsCard />)
    await user.click(screen.getByRole('button', { name: /^decline$/i }))
    const buttons = await screen.findAllByRole('button', { name: /^decline$/i })
    await user.click(buttons[buttons.length - 1])
    await waitFor(() => expect(declineOwnershipInvitation).toHaveBeenCalledWith('i1'))
  })

  it('on its own page: one h1 in the entry card, teal accept without a leading icon', async () => {
    const own = { ...INV, organization_name: 'Example Org' }
    vi.mocked(useOwnershipInvitations).mockReturnValue(listing([own]))
    vi.mocked(acceptOwnershipInvitation).mockResolvedValue({ organization_id: 't1' })
    const user = userEvent.setup()
    render(<OwnershipInvitationsCard surface="entry" />)
    expect(screen.getAllByRole('heading', { level: 1 })).toHaveLength(1)
    expect(document.querySelector('[data-entry="card"]')).not.toBeNull()
    const accept = screen.getByRole('button', { name: /accept and become owner/i })
    expect(accept).toHaveAttribute('data-variant', 'signal')
    expect(accept.querySelector('svg')).toBeNull()
    await user.click(accept)
    await waitFor(() => expect(acceptOwnershipInvitation).toHaveBeenCalledWith('i1'))
  })

  it('fills no Accept when several invitations wait: one filled button per screen at most', () => {
    const two = [
      { ...INV, organization_name: 'Example Org' },
      { ...INV, id: 'i2', organization_id: 't2', organization_name: 'Example Two' },
    ]
    vi.mocked(useOwnershipInvitations).mockReturnValue(listing(two))
    const { unmount } = render(<OwnershipInvitationsCard surface="entry" />)
    for (const b of screen.getAllByRole('button', { name: /accept and become owner/i }))
      expect(b).toHaveAttribute('data-variant', 'outline')
    // Each organization carries the shared organization avatar (initials).
    expect(
      [...document.querySelectorAll('[data-slot="org-avatar"]')].map((a) => a.textContent)
    ).toEqual(['EO', 'ET'])
    unmount()
    render(<OwnershipInvitationsCard />)
    for (const b of screen.getAllByRole('button', { name: /accept and become owner/i }))
      expect(b).toHaveAttribute('data-variant', 'outline')
  })

  it('on My account keeps the card without a page heading', () => {
    vi.mocked(useOwnershipInvitations).mockReturnValue(listing([INV]))
    render(<OwnershipInvitationsCard />)
    expect(screen.queryByRole('heading', { level: 1 })).toBeNull()
    expect(document.querySelector('[data-entry="card"]')).toBeNull()
  })
})
