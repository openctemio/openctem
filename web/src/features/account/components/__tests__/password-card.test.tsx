import { render, screen, within } from '@testing-library/react'
import userEvent from '@testing-library/user-event'
import { describe, expect, it, vi } from 'vitest'

import { PasswordCard } from '../password-card'

vi.mock('../../api/use-security', () => ({
  useChangePassword: () => ({ changePassword: vi.fn(), isChanging: false }),
}))
vi.mock('@/features/auth/api/use-auth-providers', () => ({ usePasswordPolicy: () => undefined }))
vi.stubGlobal(
  'ResizeObserver',
  class {
    observe() {}
    unobserve() {}
    disconnect() {}
  }
)

// server/docs/specs/sign-in-with-the-right-password.md, R1 and R5.
describe('PasswordCard', () => {
  it('tells the password manager whose password changes, without a visible field', async () => {
    const user = userEvent.setup()
    render(<PasswordCard isLocalAccount email="person@example.com" />)
    await user.click(screen.getByRole('button', { name: 'Change password' }))
    const dialog = await screen.findByRole('dialog')
    const inputs = [...dialog.querySelectorAll('input:not([type=checkbox])')]
    expect(inputs.map((i) => i.getAttribute('autocomplete'))).toEqual([
      'username',
      'current-password',
      'new-password',
      'new-password',
    ])
    expect(inputs[0]).toHaveValue('person@example.com')
    expect(inputs[0].closest('form')).toBe(inputs[1].closest('form'))
    // Not in the tab order and not announced: the person knows who they are.
    expect(inputs[0]).toHaveAttribute('tabindex', '-1')
    expect(inputs[0]).toHaveAttribute('aria-hidden', 'true')
    await user.type(within(dialog).getByLabelText('New password'), 'Mật khẩu')
    expect(within(dialog).getByText(/accented or other non-English letters/)).toBeInTheDocument()
  })
})
