import { describe, expect, it, vi } from 'vitest'
import { render, screen, waitFor, within } from '@testing-library/react'
import userEvent from '@testing-library/user-event'

import { revokeLetter } from '@/features/scope-letters'
import ScopeLettersPage from '../page'

vi.mock('@/components/layout', () => ({
  Main: ({ children }: { children: React.ReactNode }) => <main>{children}</main>,
}))
vi.mock('@/features/shared', async (orig) => ({
  ...(await orig<typeof import('@/features/shared')>()),
  GatedSectionTabs: () => null,
}))
vi.mock('@/lib/permissions', async (orig) => ({
  ...(await orig<typeof import('@/lib/permissions')>()),
  useHasPermission: () => true,
}))
vi.mock('@/features/scope-letters', async (orig) => ({
  ...(await orig<typeof import('@/features/scope-letters')>()),
  useLetters: () => ({
    data: [
      {
        id: 'l1',
        title: 'Q4 pentest authorization',
        issuer: 'Acme',
        reference: 'REF-1',
        valid_from: '2026-10-01',
        valid_until: '2026-12-31',
        in_effect: true,
        entry_count: 3,
        file_sha256: 'a'.repeat(64),
        created_at: '2026-10-01T00:00:00Z',
      },
    ],
    error: undefined,
    isLoading: false,
    mutate: vi.fn(),
  }),
  revokeLetter: vi.fn(() => Promise.resolve({})),
}))
vi.mock('sonner', () => ({ toast: { success: vi.fn(), error: vi.fn() } }))

describe('Authorization letters on a phone', () => {
  it('shows each letter as a card, not a table that scrolls sideways', () => {
    const width = window.innerWidth
    Object.defineProperty(window, 'innerWidth', { configurable: true, value: 390 })
    try {
      render(<ScopeLettersPage />)
      expect(screen.getByRole('table', { hidden: true }).closest('.rounded-md.border')).toHaveClass(
        'hidden'
      )
      // The issuer is the card's subtitle (its value, no label); the validity
      // dates are labelled fields.
      expect(screen.getByText('Valid from', { selector: 'dt' })).toBeInTheDocument()
      expect(screen.getByText('Valid until', { selector: 'dt' })).toBeInTheDocument()
      expect(document.querySelector('[data-slot="mobile-card-subtitle"]')).toHaveTextContent('Acme')
      // The state stays on the card (its title line), not dropped.
      expect(screen.getAllByText(/In effect|Ends in|Expired/).length).toBeGreaterThan(0)
    } finally {
      Object.defineProperty(window, 'innerWidth', { configurable: true, value: width })
    }
  })
})

describe('Authorization letters revoke', () => {
  it('asks before revoking and names the letter', async () => {
    render(<ScopeLettersPage />)
    await userEvent.click(screen.getByRole('button', { name: 'Revoke' }))
    expect(revokeLetter).not.toHaveBeenCalled()
    const dialog = await screen.findByRole('alertdialog')
    expect(dialog).toHaveTextContent('Revoke the letter "Q4 pentest authorization"?')
    expect(dialog).toHaveTextContent('Scope entries that stop now: 3')
    const confirm = within(dialog).getByRole('button', { name: 'Revoke letter' })
    // A revoked letter cannot be reinstated, so its title is typed first.
    expect(confirm).toBeDisabled()
    await userEvent.type(within(dialog).getByRole('textbox'), 'Q4 pentest authorization')
    await userEvent.click(confirm)
    await waitFor(() => expect(revokeLetter).toHaveBeenCalledWith('l1'))
  })
})
