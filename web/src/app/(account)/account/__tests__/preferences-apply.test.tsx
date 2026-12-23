/**
 * Preferences (R7): a change applies at once and says Saved; on an error the
 * old value returns with the reason. Theme is a radio group.
 */
import { describe, it, expect, vi, beforeEach } from 'vitest'
import { render, screen, waitFor } from '@testing-library/react'
import userEvent from '@testing-library/user-event'

const h = vi.hoisted(() => ({
  update: vi.fn(),
  toastOk: vi.fn(),
  prefs: { theme: 'light', language: 'en', findings_informational: 'default' },
}))
vi.mock('sonner', () => ({ toast: { success: h.toastOk, error: vi.fn() } }))
vi.mock('@/components/link', () => ({
  default: ({ href, children, ...rest }: { href: string; children: React.ReactNode }) => (
    <a href={href} {...rest}>
      {children}
    </a>
  ),
}))
vi.mock('next-themes', () => ({ useTheme: () => ({ theme: 'light', setTheme: vi.fn() }) }))
vi.mock('next/navigation', () => ({
  useRouter: () => ({ push: vi.fn(), replace: vi.fn(), refresh: vi.fn(), prefetch: vi.fn() }),
}))
vi.mock('@/features/account', async (orig) => ({
  ...(await orig<object>()),
  usePreferences: () => ({ preferences: h.prefs, isLoading: false, mutate: vi.fn() }),
  useUpdatePreferences: () => ({ updatePreferences: h.update, isUpdating: false }),
}))

import PreferencesPage from '../preferences/page'

describe('Preferences page', () => {
  beforeEach(() => vi.clearAllMocks())

  it('shows the theme as a radio group of three', () => {
    render(<PreferencesPage />)
    const group = screen.getByRole('radiogroup', { name: 'Theme' })
    expect(group.querySelectorAll('[role="radio"]')).toHaveLength(3)
    expect(screen.getByRole('radio', { name: 'Light' })).toBeChecked()
  })

  it('applies a theme at once, with no save bar, and says Saved', async () => {
    h.update.mockResolvedValue({})
    render(<PreferencesPage />)
    await userEvent.click(screen.getByRole('radio', { name: 'Dark' }))
    await waitFor(() => expect(h.update).toHaveBeenCalledWith({ theme: 'dark' }))
    expect(screen.getByRole('radio', { name: 'Dark' })).toBeChecked()
    expect(await screen.findByText('Saved')).toBeInTheDocument()
    expect(document.querySelector('[data-slot="settings-save-bar"]')).toBeNull()
  })

  it('puts the old value back and says why when the save fails', async () => {
    h.update.mockRejectedValue(new Error('Could not save your preferences'))
    render(<PreferencesPage />)
    await userEvent.click(screen.getByRole('radio', { name: 'Dark' }))
    expect(await screen.findByRole('alert')).toHaveTextContent('Could not save your preferences')
    expect(screen.getByRole('radio', { name: 'Light' })).toBeChecked()
    expect(screen.getByRole('radio', { name: 'Dark' })).not.toBeChecked()
  })

  it('points to the organization for notifications, in a row of Preferences', () => {
    render(<PreferencesPage />)
    expect(screen.getByText('Set in each organization.')).toBeInTheDocument()
    expect(screen.getByRole('link', { name: 'Open' })).toHaveAttribute('href', '/settings/me')
  })
})
