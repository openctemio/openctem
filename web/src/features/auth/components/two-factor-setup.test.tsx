/**
 * The two-factor page names the step the API asked for. A person whose 2FA is
 * already on is only asked for a code, so the page must not say "Set up" and
 * then show no QR code (UI audit 2026-11-27, /two-factor-setup).
 */
import { fireEvent, render, screen } from '@testing-library/react'
import { describe, expect, it, vi } from 'vitest'

const start = vi.fn()
vi.mock('../actions/local-auth-actions', () => ({
  cancelMfaAction: vi.fn(),
  confirmMfaEnrollmentAction: vi.fn(),
  finishMfaEnrollmentAction: vi.fn(),
  startMfaEnrollmentAction: vi.fn(() => new Promise(() => {})),
  verifyMfaAction: vi.fn(),
  selectTenantAction: vi.fn(),
  localLogoutAction: vi.fn(() => Promise.resolve()),
  startSessionMfaAction: () => start(),
}))
vi.mock('@/lib/session-navigation', () => ({ navigateAfterSessionChange: vi.fn() }))

import { TwoFactorSetup } from './two-factor-setup'

describe('TwoFactorSetup heading', () => {
  it('says "Confirm" with one heading when 2FA is already on', async () => {
    start.mockResolvedValue({ success: true, purpose: 'verify' })
    render(<TwoFactorSetup />)
    expect(
      await screen.findByRole('heading', { name: 'Confirm two-factor authentication' })
    ).toBeInTheDocument()
    expect(screen.queryByText('Set up two-factor authentication')).not.toBeInTheDocument()
    // The verify step does not add a second heading under the page's own.
    expect(screen.getAllByRole('heading')).toHaveLength(1)
    expect(screen.getByLabelText('Authentication code')).toBeInTheDocument()
  })

  it('says "Set up" when the person has no second factor yet', async () => {
    start.mockResolvedValue({ success: true, purpose: 'enroll' })
    render(<TwoFactorSetup />)
    expect(
      await screen.findByRole('heading', { name: 'Set up two-factor authentication' })
    ).toBeInTheDocument()
  })

  it('Cancel is not a dead end: no alert, a way to start again and a way to the account', async () => {
    start.mockResolvedValue({ success: true, purpose: 'verify' })
    render(<TwoFactorSetup />)
    fireEvent.click(await screen.findByRole('button', { name: 'Cancel' }))
    expect(await screen.findByText('Two-factor authentication was cancelled')).toBeInTheDocument()
    expect(screen.queryByRole('alert')).toBeNull()
    expect(screen.queryByText('Two-factor setup did not finish')).toBeNull()
    expect(screen.getByRole('link', { name: 'Back to your account' })).toHaveAttribute(
      'href',
      '/account'
    )
    // Start again asks the API for a new challenge.
    const calls = start.mock.calls.length
    fireEvent.click(screen.getByRole('button', { name: 'Start again' }))
    expect(await screen.findByLabelText('Authentication code')).toBeInTheDocument()
    expect(start.mock.calls.length).toBe(calls + 1)
  })

  it('a start that fails also offers the way to the account', async () => {
    start.mockResolvedValue({ success: false, error: 'No answer' })
    render(<TwoFactorSetup />)
    expect(await screen.findByRole('alert')).toHaveTextContent('No answer')
    expect(screen.getByRole('link', { name: 'Back to your account' })).toBeInTheDocument()
  })
})
