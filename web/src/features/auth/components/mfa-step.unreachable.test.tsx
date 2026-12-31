/** The second sign-in step while the server cannot be reached. */

import { render, screen, waitFor } from '@testing-library/react'
import userEvent from '@testing-library/user-event'
import { beforeEach, describe, expect, it, vi } from 'vitest'

const actions = vi.hoisted(() => ({
  verifyMfaAction: vi.fn(),
  startMfaEnrollmentAction: vi.fn(),
  confirmMfaEnrollmentAction: vi.fn(),
  cancelMfaAction: vi.fn(),
  finishMfaEnrollmentAction: vi.fn(),
}))
vi.mock('../actions/local-auth-actions', () => actions)

import { MfaStep } from './mfa-step'

const lost = () => Promise.reject(new TypeError('Failed to fetch'))
const SENTENCE = 'Could not reach the server. Check your connection and try again.'

function step(purpose: 'verify' | 'enroll') {
  const onDone = vi.fn()
  const onCancel = vi.fn()
  render(<MfaStep purpose={purpose} onDone={onDone} onCancel={onCancel} />)
  return { user: userEvent.setup(), onDone, onCancel }
}

describe('the second sign-in step without a connection', () => {
  beforeEach(() => {
    vi.clearAllMocks()
    actions.startMfaEnrollmentAction.mockResolvedValue({
      success: true,
      secret: 'JBSWY3DPEHPK3PXP',
      otpauthUri: 'otpauth://totp/x:qa@example.com?secret=JBSWY3DPEHPK3PXP&issuer=x',
    })
  })

  it('still goes back to the password form', async () => {
    actions.cancelMfaAction.mockImplementation(lost)
    const { user, onCancel } = step('verify')
    await user.click(screen.getByRole('button', { name: 'Back to sign in' }))
    await waitFor(() => expect(onCancel).toHaveBeenCalledTimes(1))
  })

  it('goes back and says why when the setup could not start', async () => {
    actions.startMfaEnrollmentAction.mockImplementation(lost)
    const { onCancel } = step('enroll')
    await waitFor(() => expect(onCancel).toHaveBeenCalledWith(SENTENCE))
  })

  it('keeps the backup codes on the screen, and continues when the connection is back', async () => {
    const signedIn = { success: true, recoveryCodes: ['aaaa-bbbb'] }
    actions.confirmMfaEnrollmentAction.mockResolvedValue(signedIn)
    actions.finishMfaEnrollmentAction.mockImplementationOnce(lost).mockResolvedValue(signedIn)
    const { user, onDone, onCancel } = step('enroll')
    await waitFor(() => expect(screen.getByLabelText('Authentication code')).toBeEnabled())
    await user.type(screen.getByLabelText('Authentication code'), '123456')
    await user.click(await screen.findByRole('checkbox', { name: /saved my backup codes/ }))
    await user.click(screen.getByRole('button', { name: 'Continue' }))
    expect(await screen.findByRole('alert')).toHaveTextContent(SENTENCE)
    expect(screen.getByText('Save your backup codes')).toBeInTheDocument()
    expect(onCancel).not.toHaveBeenCalled()
    await user.click(screen.getByRole('button', { name: 'Continue' }))
    await waitFor(() => expect(onDone).toHaveBeenCalledWith(signedIn))
    expect(screen.queryByRole('alert')).not.toBeInTheDocument()
  })
})
