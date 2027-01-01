import { describe, it, expect, vi, beforeEach } from 'vitest'
import { render, screen, waitFor, within } from '@testing-library/react'
import userEvent from '@testing-library/user-event'

import { purgeOrganization, setOrganizationSuspended } from '../api/use-admin-organizations'
import {
  OrganizationDangerZone,
  OrganizationPurgeAction,
  OrganizationStatusBadge,
  OrganizationSuspendedNotice,
  OrganizationSuspensionAction,
} from '../components/organization-suspension'
import type { AdminOrganization } from '../types'

vi.mock('../api/use-admin-organizations', async (orig) => ({
  ...(await orig<typeof import('../api/use-admin-organizations')>()),
  setOrganizationSuspended: vi.fn(),
  purgeOrganization: vi.fn(),
}))
vi.mock('sonner', () => ({ toast: { success: vi.fn(), error: vi.fn() } }))

globalThis.ResizeObserver ??= class {
  observe() {}
  unobserve() {}
  disconnect() {}
}

function org(patch: Partial<AdminOrganization> = {}): AdminOrganization {
  return {
    id: 'o1',
    name: 'Acme',
    slug: 'acme',
    created_at: '2026-10-01T00:00:00Z',
    active_members: 3,
    owner_emails: [],
    owner_domains: [],
    owner_count: 1,
    saml_enabled: false,
    active_identity_providers: 0,
    verified_domains: 0,
    sso_enforced: false,
    limits_apply: false,
    status: 'active',
    ...patch,
  }
}

describe('Organization suspension', () => {
  beforeEach(() => vi.clearAllMocks())

  it('suspends with a reason', async () => {
    const user = userEvent.setup()
    const onDone = vi.fn()
    vi.mocked(setOrganizationSuspended).mockResolvedValue({ status: 'suspended' })
    render(<OrganizationSuspensionAction org={org()} onDone={onDone} />)
    await user.click(screen.getByRole('button', { name: 'Suspend organization' }))
    await user.type(screen.getByLabelText(/^reason$/i), 'Abuse report 12: phishing pages')
    const buttons = screen.getAllByRole('button', { name: 'Suspend organization' })
    await user.click(buttons[buttons.length - 1])
    await waitFor(() =>
      expect(setOrganizationSuspended).toHaveBeenCalledWith(
        'o1',
        true,
        'Abuse report 12: phishing pages',
        undefined
      )
    )
    await waitFor(() => expect(onDone).toHaveBeenCalled())
  })

  it('offers the lift on a suspended organization and shows why it is suspended', async () => {
    const user = userEvent.setup()
    vi.mocked(setOrganizationSuspended).mockResolvedValue({ status: 'active' })
    const suspended = org({
      status: 'suspended',
      suspended_reason: 'Unpaid invoice 2026-09',
      suspended_at: '2026-10-10T00:00:00Z',
    })
    render(
      <>
        <OrganizationStatusBadge org={suspended} />
        <OrganizationSuspendedNotice org={suspended} />
        <OrganizationSuspensionAction org={suspended} onDone={vi.fn()} />
      </>
    )
    expect(screen.getByTestId('org-suspended')).toHaveTextContent('Suspended')
    expect(screen.getByText('Reason: Unpaid invoice 2026-09')).toBeInTheDocument()
    await user.click(screen.getByRole('button', { name: 'Lift suspension' }))
    await user.type(screen.getByLabelText(/^reason$/i), 'Invoice paid, ticket 5521')
    const buttons = screen.getAllByRole('button', { name: 'Lift suspension' })
    await user.click(buttons[buttons.length - 1])
    await waitFor(() =>
      expect(setOrganizationSuspended).toHaveBeenCalledWith(
        'o1',
        false,
        'Invoice paid, ticket 5521',
        undefined
      )
    )
  })

  it('an organization waiting for deletion: badge, due date, no suspend button', () => {
    const pending = org({ status: 'pending_deletion', deletion_due_at: '2026-11-01T09:00:00Z' })
    render(
      <>
        <OrganizationStatusBadge org={pending} />
        <OrganizationSuspendedNotice org={pending} />
        <OrganizationSuspensionAction org={pending} onDone={vi.fn()} />
      </>
    )
    expect(screen.getByTestId('org-pending-deletion')).toHaveTextContent('Deletion scheduled')
    expect(screen.getByTestId('org-pending-deletion-notice')).toBeInTheDocument()
    expect(screen.queryByRole('button', { name: /suspend/i })).toBeNull()
  })

  it('deletes now with a reason and a fresh code', async () => {
    const user = userEvent.setup()
    const onDone = vi.fn()
    vi.mocked(purgeOrganization).mockResolvedValue({ status: 'deleted' })
    render(<OrganizationPurgeAction org={org()} onDone={onDone} />)
    await user.click(screen.getByRole('button', { name: 'Delete now' }))
    await user.type(screen.getByLabelText(/^reason$/i), 'Legal request 2026-17 from counsel')
    await user.type(screen.getByLabelText(/code from your authenticator/i), '123456')
    const buttons = screen.getAllByRole('button', { name: 'Delete now' })
    const confirm = buttons[buttons.length - 1]
    // The organization's name must be typed first; Enter in that field does nothing.
    expect(confirm).toBeDisabled()
    await user.type(screen.getByTestId('admin-confirm-typed'), `${org().name}{Enter}`)
    expect(purgeOrganization).not.toHaveBeenCalled()
    expect(confirm).toBeEnabled()
    await user.click(confirm)
    await waitFor(() =>
      expect(purgeOrganization).toHaveBeenCalledWith(
        'o1',
        'Legal request 2026-17 from counsel',
        '123456'
      )
    )
    await waitFor(() => expect(onDone).toHaveBeenCalled())
  })

  it('shows nothing for an active organization', () => {
    const { container } = render(
      <>
        <OrganizationStatusBadge org={org()} />
        <OrganizationSuspendedNotice org={org()} />
      </>
    )
    expect(container).toBeEmptyDOMElement()
  })

  it('groups suspend and delete in the danger zone, by permission and state', () => {
    const { rerender } = render(
      <OrganizationDangerZone
        org={org()}
        canSuspend
        canPurge
        onChanged={vi.fn()}
        onDeleted={vi.fn()}
      />
    )
    const zone = screen.getByRole('heading', { name: 'Danger zone' }).closest('section')!
    expect(within(zone).getByRole('button', { name: 'Suspend organization' })).toBeInTheDocument()
    expect(within(zone).getByRole('button', { name: 'Delete now' })).toBeInTheDocument()

    // An operator without purge: suspend only. A suspended organization is
    // lifted from the header, so the zone holds only the delete.
    rerender(
      <OrganizationDangerZone
        org={org()}
        canSuspend
        canPurge={false}
        onChanged={vi.fn()}
        onDeleted={vi.fn()}
      />
    )
    expect(screen.queryByRole('button', { name: 'Delete now' })).toBeNull()
    rerender(
      <OrganizationDangerZone
        org={org({ status: 'suspended' })}
        canSuspend
        canPurge
        onChanged={vi.fn()}
        onDeleted={vi.fn()}
      />
    )
    expect(screen.queryByRole('button', { name: 'Suspend organization' })).toBeNull()
    rerender(
      <OrganizationDangerZone
        org={org()}
        canSuspend={false}
        canPurge={false}
        onChanged={vi.fn()}
        onDeleted={vi.fn()}
      />
    )
    expect(screen.queryByRole('heading', { name: 'Danger zone' })).toBeNull()
  })
})
