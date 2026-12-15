/**
 * The organization picker marks a suspended organization and does not offer
 * it: it is listed last, says Suspended, and cannot be chosen (choosing it
 * only led back to the suspension page).
 */
import { describe, expect, it, vi } from 'vitest'
import { render, screen, within } from '@testing-library/react'
import userEvent from '@testing-library/user-event'
import { I18nProvider } from '@/context/i18n-provider'
import SelectTenantPage from '../page'

const select = vi.fn().mockResolvedValue({ success: false })
vi.mock('next/navigation', () => ({ useRouter: () => ({ push: vi.fn() }) }))
vi.mock('sonner', () => ({ toast: { success: vi.fn(), error: vi.fn() } }))
vi.mock('@/lib/session-navigation', () => ({ navigateAfterSessionChange: vi.fn() }))
vi.mock('@/features/auth/hooks/use-can-create-organization', () => ({
  useCanCreateOrganization: () => ({ canCreate: false }),
}))
vi.mock('@/features/auth/actions/local-auth-actions', () => ({
  selectTenantAction: (...a: unknown[]) => select(...a),
  localLogoutAction: vi.fn(),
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
    const rows = within(await screen.findByRole('list', { name: 'Organizations' })).getAllByRole(
      'button'
    )
    expect(rows.map((r) => r.textContent)).toEqual([
      expect.stringContaining('Open Org'),
      expect.stringContaining('Frozen Org'),
    ])
    expect(rows[0]).toBeEnabled()
    expect(rows[0]).not.toHaveTextContent('Suspended')
    expect(rows[1]).toBeDisabled()
    expect(within(rows[1]).getByText('Suspended')).toBeInTheDocument()
    expect(rows[1]).toHaveAccessibleDescription(
      'This organization is suspended and cannot be opened. Contact support.'
    )
    await userEvent.click(rows[1])
    expect(select).not.toHaveBeenCalled()
    await userEvent.click(rows[0])
    expect(select).toHaveBeenCalledWith('o1')
  })
})
