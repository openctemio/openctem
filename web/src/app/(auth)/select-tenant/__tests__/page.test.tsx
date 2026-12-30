/**
 * The organization picker marks a suspended organization and does not offer
 * it: it is listed last, says Suspended, and cannot be chosen (choosing it
 * only led back to the suspension page).
 */
import { afterEach, describe, expect, it, vi } from 'vitest'
import { render, screen, waitFor, within } from '@testing-library/react'
import userEvent from '@testing-library/user-event'
import { I18nProvider } from '@/context/i18n-provider'
import SelectTenantPage from '../page'

const select = vi.fn().mockResolvedValue({ success: false })
const cancelDeletion = vi.fn().mockResolvedValue({ success: true })
const navigate = vi.hoisted(() => vi.fn())
vi.mock('@/lib/sign-out', () => ({ signOutOrSay: vi.fn(async () => true) }))
vi.mock('next/navigation', () => ({ useRouter: () => ({ push: vi.fn() }) }))
vi.mock('sonner', () => ({ toast: { success: vi.fn(), error: vi.fn() } }))
vi.mock('@/lib/session-navigation', () => ({ navigateAfterSessionChange: navigate }))
vi.mock('@/features/auth/hooks/use-can-create-organization', () => ({
  useCanCreateOrganization: () => ({ canCreate: false }),
}))
vi.mock('@/features/auth/actions/local-auth-actions', () => ({
  selectTenantAction: (...a: unknown[]) => select(...a),
  cancelOrganizationDeletionAction: (...a: unknown[]) => cancelDeletion(...a),
}))
vi.mock('@/lib/cookies', () => ({
  getCookie: (name: string) =>
    name.toLowerCase().includes('pending')
      ? JSON.stringify([
          {
            id: 's1',
            slug: 'frozen',
            name: 'Frozen Org',
            role: 'owner',
            organization_suspended: true,
          },
          {
            id: 'd1',
            slug: 'leaving',
            name: 'Leaving Org',
            role: 'owner',
            organization_suspended: true,
            deletion_due_at: '2027-01-15T09:00:00Z',
          },
          { id: 'o1', slug: 'open', name: 'Open Org', role: 'member' },
        ])
      : undefined,
}))

describe('SelectTenantPage with a suspended organization', () => {
  it('lists it last, marked Suspended, and does not let it be chosen', async () => {
    render(
      <I18nProvider locale="en">
        <SelectTenantPage />
      </I18nProvider>
    )
    const list = await screen.findByRole('list', { name: 'Organizations' })
    const rows = within(list)
      .getAllByRole('button')
      .filter((b) => b.textContent !== 'Cancel deletion')
    expect(rows.map((r) => r.textContent)).toEqual([
      expect.stringContaining('Open Org'),
      expect.stringContaining('Frozen Org'),
    ])
    expect(rows[0]).toBeEnabled()
    expect(rows[0]).not.toHaveTextContent('Suspended')
    expect(rows[1]).toBeDisabled()
    expect(within(rows[1]).getByText('Suspended')).toBeInTheDocument()
    expect(rows[1]).toHaveAccessibleDescription(
      'Suspended, so ask one of its owners, or contact support if you own it.'
    )
    await userEvent.click(rows[1])
    expect(select).not.toHaveBeenCalled()
    await userEvent.click(rows[0])
    expect(select).toHaveBeenCalledWith('o1')
  })

  it('offers the owner to cancel a waiting deletion, then reads the list again', async () => {
    render(
      <I18nProvider locale="en">
        <SelectTenantPage />
      </I18nProvider>
    )
    const row = (await screen.findByText('Leaving Org')).closest('li') as HTMLElement
    expect(row).toHaveTextContent('Deleted on')
    expect(row).not.toHaveTextContent('Suspended')
    await userEvent.click(within(row).getByRole('button', { name: 'Cancel deletion' }))
    expect(cancelDeletion).toHaveBeenCalledWith('d1')
    expect(navigate).toHaveBeenCalledWith('/auth/continue')
  })
})

describe('SelectTenantPage reached on the way somewhere', () => {
  afterEach(() => {
    window.history.replaceState(null, '', '/')
    navigate.mockClear()
    select.mockResolvedValue({ success: false })
  })

  it.each([
    [
      '?next=%2Foauth%2Fconsent%3Frequest%3Dabc',
      '/oauth/consent?request=abc',
    ],
    ['?next=https%3A%2F%2Fevil.example%2Fx', '/'],
    ['?next=%2F%2Fevil.example', '/'],
    ['', '/'],
  ])('%s goes on to %s', async (query, to) => {
    window.history.replaceState(null, '', `/select-tenant${query}`)
    select.mockResolvedValue({ success: true })
    render(
      <I18nProvider locale="en">
        <SelectTenantPage />
      </I18nProvider>
    )
    await userEvent.click(await screen.findByRole('button', { name: /Open Org/ }))
    await waitFor(() => expect(navigate).toHaveBeenCalledWith(to, expect.anything()))
  })
})
