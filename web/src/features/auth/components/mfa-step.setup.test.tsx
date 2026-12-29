/** A wrong code during the setup says which entry of the app to use. */
import { render, screen, waitFor } from '@testing-library/react'
import userEvent from '@testing-library/user-event'
import { StrictMode } from 'react'
import { beforeEach, expect, it, vi } from 'vitest'

import { I18nProvider } from '@/context/i18n-provider'

const actions = vi.hoisted(() => ({
  cancelMfaAction: vi.fn(),
  confirmMfaEnrollmentAction: vi.fn(),
  finishMfaEnrollmentAction: vi.fn(),
  startMfaEnrollmentAction: vi.fn(),
  verifyMfaAction: vi.fn(),
}))
vi.mock('../actions/local-auth-actions', () => actions)

import { MfaStep } from './mfa-step'

beforeEach(() => {
  vi.clearAllMocks()
  actions.startMfaEnrollmentAction.mockResolvedValue({
    success: true,
    secret: 'JBSWY3DPEHPK3PXP',
    otpauthUri: 'otpauth://totp/OpenCTEM:ana@example.com?secret=JBSWY3DPEHPK3PXP&issuer=OpenCTEM',
  })
  actions.confirmMfaEnrollmentAction.mockResolvedValue({ success: false, code: 'MFA_CODE_INVALID' })
})

it.each([
  [
    'en',
    'If your app has two entries for "OpenCTEM: ana@example.com", use the newest one and delete the older one.',
  ],
  [
    'vi',
    'Nếu ứng dụng có hai mục "OpenCTEM: ana@example.com", hãy dùng mục mới nhất và xóa mục cũ.',
  ],
] as const)('%s', async (locale, text) => {
  const user = userEvent.setup()
  render(
    <StrictMode>
      <I18nProvider locale={locale}>
        <MfaStep purpose="enroll" onDone={vi.fn()} onCancel={vi.fn()} />
      </I18nProvider>
    </StrictMode>
  )
  await screen.findByText('JBSW Y3DP EHPK 3PXP')
  const input = document.getElementById('enroll-code') as HTMLInputElement
  await user.type(input, '000000')
  await waitFor(() => expect(screen.getByRole('alert')).toHaveTextContent(text))
  // The same key stays on screen, and it was started once.
  expect(screen.getByText('JBSW Y3DP EHPK 3PXP')).toBeInTheDocument()
  expect(actions.startMfaEnrollmentAction).toHaveBeenCalledTimes(1)
})
