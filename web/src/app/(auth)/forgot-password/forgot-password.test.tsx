import { describe, it, expect, vi } from 'vitest'
import { fireEvent, render, screen, waitFor } from '@testing-library/react'
import userEvent from '@testing-library/user-event'
import { renderTypedEarly, typeInto } from '@/test/__tests__/typed-early'
import { toast } from 'sonner'

import { useEmailUnavailable } from '@/features/auth/api/use-auth-providers'
import { forgotPasswordAction } from '@/features/auth/actions/local-auth-actions'
import ForgotPasswordPage from './page'

vi.mock('sonner', () => ({ toast: { success: vi.fn(), error: vi.fn() } }))

vi.mock('@/features/auth/api/use-auth-providers', () => ({
  useEmailUnavailable: vi.fn(() => false),
  usePasswordPolicy: () => undefined,
}))
vi.mock('@/features/auth/actions/local-auth-actions', () => ({ forgotPasswordAction: vi.fn() }))

describe('forgot password', () => {
  it('asks for an email address when the server can send email', () => {
    render(<ForgotPasswordPage />)
    expect(screen.getByRole('button', { name: /send reset link/i })).toBeInTheDocument()
  })

  it('says after sending that a link asked for a few minutes ago still serves', async () => {
    vi.mocked(useEmailUnavailable).mockReturnValue(false)
    vi.mocked(forgotPasswordAction).mockResolvedValueOnce({
      success: true,
      message: 'ok',
      data: null,
    })
    render(<ForgotPasswordPage />)
    fireEvent.change(screen.getByLabelText(/email/i), { target: { value: 'a@example.com' } })
    fireEvent.click(screen.getByRole('button', { name: /send reset link/i }))
    expect(
      await screen.findByText(/If you asked a few minutes ago, use the link you already have/)
    ).toBeInTheDocument()
  })

  it('does not promise an email when the server cannot send one', () => {
    vi.mocked(useEmailUnavailable).mockReturnValue(true)
    render(<ForgotPasswordPage />)
    expect(screen.getByText(/ask your administrator for a reset link/i)).toBeInTheDocument()
    expect(screen.queryByRole('button', { name: /send reset link/i })).toBeNull()
    expect(screen.queryByLabelText(/email/i)).toBeNull()
  })

  it('says a wrong address under the field in the app language, and sends nothing', async () => {
    vi.mocked(useEmailUnavailable).mockReturnValue(false)
    vi.mocked(forgotPasswordAction).mockClear()
    render(<ForgotPasswordPage />)
    const field = screen.getByLabelText(/email/i)
    // The browser's own bubble (its language, one field at a time) is off.
    expect(field.closest('form')).toHaveAttribute('novalidate')
    fireEvent.change(field, { target: { value: 'not-an-address' } })
    fireEvent.click(screen.getByRole('button', { name: /send reset link/i }))
    expect(await screen.findByText('Enter a valid email address')).toBeInTheDocument()
    expect(forgotPasswordAction).not.toHaveBeenCalled()
  })

  it('shows a refused request once, as a banner on the page', async () => {
    vi.mocked(useEmailUnavailable).mockReturnValue(false)
    vi.mocked(forgotPasswordAction).mockResolvedValue({ success: false, error: 'refused' })
    render(<ForgotPasswordPage />)
    fireEvent.change(screen.getByLabelText(/email/i), { target: { value: 'a@example.com' } })
    fireEvent.click(screen.getByRole('button', { name: /send reset link/i }))
    expect(await screen.findByRole('alert')).toHaveTextContent(/something went wrong/i)
    expect(vi.mocked(toast.error)).not.toHaveBeenCalled()
  })

  it.each(['Enter', 'the button'])('keeps the place after a refusal, sent with %s', async (how) => {
    vi.mocked(useEmailUnavailable).mockReturnValue(false)
    vi.mocked(forgotPasswordAction).mockReset()
    let answer: (r: unknown) => void = () => {}
    vi.mocked(forgotPasswordAction).mockReturnValue(
      new Promise((resolve) => (answer = resolve as (r: unknown) => void)) as ReturnType<
        typeof forgotPasswordAction
      >
    )
    const user = userEvent.setup()
    render(<ForgotPasswordPage />)
    const field = screen.getByLabelText(/email/i)
    const button = screen.getByRole('button', { name: /send reset link/i })
    await user.type(field, 'a@example.com')
    if (how === 'Enter') await user.keyboard('{Enter}{Enter}{Enter}')
    else await user.click(button)
    await waitFor(() => expect(forgotPasswordAction).toHaveBeenCalled())
    expect(field).toBeEnabled()
    expect(field).toHaveAttribute('readonly')
    answer({ success: false, error: 'refused' })
    await screen.findByRole('alert')
    expect(how === 'Enter' ? field : button).toHaveFocus()
    if (how === 'Enter') {
      await user.keyboard('.vn')
      expect(field).toHaveValue('a@example.com.vn')
    }
    expect(forgotPasswordAction).toHaveBeenCalledTimes(1)
  })

  it('keeps and sends what was typed before the page was live', async () => {
    vi.mocked(useEmailUnavailable).mockReturnValue(false)
    vi.mocked(forgotPasswordAction).mockReset()
    vi.mocked(forgotPasswordAction).mockResolvedValue({ success: false, error: 'refused' })
    renderTypedEarly(<ForgotPasswordPage />, (page) =>
      typeInto(page, '[name="email"]', 'a@example.com')
    )
    const field = screen.getByLabelText(/email/i)
    fireEvent.submit(field.closest('form')!)
    await waitFor(() => expect(forgotPasswordAction).toHaveBeenCalledWith('a@example.com'))
    expect(field).toHaveValue('a@example.com')
  })
})
