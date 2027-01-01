/**
 * The two-factor page names the step the API asked for. A person whose 2FA is
 * already on is only asked for a code, so the page must not say "Set up" and
 * then show no QR code (UI audit 2026-11-27, /two-factor-setup).
 */
import { fireEvent, render, screen, waitFor } from '@testing-library/react'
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

import { navigateAfterSessionChange } from '@/lib/session-navigation'
import {
  localLogoutAction,
  selectTenantAction,
  verifyMfaAction,
} from '../actions/local-auth-actions'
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

  // Sent here by the turn-on of an organization's own sign-in: the organization
  // does not have to require two-factor, so the page must not say it does.
  it('gives the turn-on as the reason when the person comes from it', async () => {
    start.mockResolvedValue({ success: true, purpose: 'enroll' })
    render(<TwoFactorSetup next="/settings/sign-in?turn_on=11111111-1111-4111-8111-111111111111" />)
    expect(await screen.findByText(/Changing how people sign in needs a code/)).toBeInTheDocument()
    expect(screen.queryByText(/Your organization now requires/)).toBeNull()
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

// Signed in through the organization, and the account has no second factor:
// trying again never works, so the page offers the one step that does.
describe('TwoFactorSetup without a second factor after an organization sign-in', () => {
  it('an account with a password signs in with it once', async () => {
    start.mockResolvedValue({ success: false, code: 'MFA_FEDERATED_SESSION', error: 'x' })
    render(<TwoFactorSetup next="/findings" />)
    fireEvent.click(await screen.findByRole('button', { name: 'Sign in with email and password' }))
    expect(localLogoutAction).toHaveBeenCalledWith(
      '/login?reason=mfa_required&returnTo=%2Ffindings'
    )
    expect(screen.queryByRole('button', { name: 'Try again' })).toBeNull()
    expect(screen.queryByRole('alert')).toBeNull()
  })

  it('an account without a password learns who can help', async () => {
    start.mockResolvedValue({ success: false, code: 'MFA_NO_OWN_SIGN_IN', error: 'x' })
    render(<TwoFactorSetup />)
    expect(
      await screen.findByText(/An administrator of the organization can help you/)
    ).toBeInTheDocument()
    expect(screen.queryByRole('button')).toBeNull()
    expect(screen.getByRole('link', { name: 'Back to your account' })).toBeInTheDocument()
  })
})

describe('TwoFactorSetup when it is done', () => {
  it.each([
    ['/findings?q=1', '/findings?q=1'],
    ['/..//other.example/x', '/'],
    ['/%2e%2e//other.example/x', '/'],
  ])('with next=%j opens %j', async (next, want) => {
    vi.mocked(navigateAfterSessionChange).mockClear()
    start.mockResolvedValue({ success: true, purpose: 'verify' })
    vi.mocked(verifyMfaAction).mockResolvedValue({ success: true } as never)
    vi.mocked(selectTenantAction).mockResolvedValue({ success: true } as never)
    render(<TwoFactorSetup next={next} org="11111111-1111-4111-8111-111111111111" />)
    fireEvent.change(await screen.findByLabelText('Authentication code'), {
      target: { value: '123456' },
    })
    await waitFor(() => expect(navigateAfterSessionChange).toHaveBeenCalledWith(want))
  })
})
