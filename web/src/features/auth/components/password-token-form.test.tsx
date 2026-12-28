import { describe, it, expect, vi, beforeEach } from 'vitest'
import { fireEvent, render, screen, waitFor } from '@testing-library/react'
import userEvent from '@testing-library/user-event'
import { renderTypedEarly, typeInto } from '@/test/__tests__/typed-early'
import { toast } from 'sonner'

import { resetPasswordAction } from '../actions/local-auth-actions'
import { PasswordTokenForm } from './password-token-form'

vi.mock('../actions/local-auth-actions', () => ({ resetPasswordAction: vi.fn() }))
vi.mock('sonner', () => ({ toast: { success: vi.fn(), error: vi.fn() } }))
// The policy the API reports (GET /auth/providers); the form keeps no copy.
const policy = vi.hoisted(() => ({
  current: {
    min_length: 16,
    require_uppercase: true,
    require_lowercase: true,
    require_number: true,
    require_special: false,
    reset_link_valid_minutes: 60,
  } as Record<string, unknown> | undefined,
}))
vi.mock('../api/use-auth-providers', () => ({
  usePasswordPolicy: () => policy.current,
  useEmailUnavailable: () => false,
}))

// The checkbox measures itself with ResizeObserver, which jsdom lacks.
vi.stubGlobal(
  'ResizeObserver',
  class {
    observe() {}
    unobserve() {}
    disconnect() {}
  }
)

const mockReset = vi.mocked(resetPasswordAction)
const PASSWORD = 'Str0ng!Passw0rd#2026'

async function fillAndSubmit(button: RegExp) {
  const user = userEvent.setup()
  const [pw, confirm] = screen.getAllByPlaceholderText(/password/i)
  await user.type(pw, PASSWORD)
  await user.type(confirm, PASSWORD)
  await user.click(screen.getByRole('button', { name: button }))
}

describe('PasswordTokenForm', () => {
  beforeEach(() => vi.clearAllMocks())

  it('setup mode uses the set-password wording and posts the same reset call', async () => {
    mockReset.mockResolvedValue({ success: true, data: null, message: 'ok' })
    render(<PasswordTokenForm mode="setup" token="tok-1" />)

    expect(screen.getByText('Set your password')).toBeInTheDocument()
    await fillAndSubmit(/^set password$/i)

    await waitFor(() => expect(mockReset).toHaveBeenCalledWith('tok-1', PASSWORD, false, undefined))
    expect(
      await screen.findByText('Your password is set. Sign in to continue.')
    ).toBeInTheDocument()
  })

  it('reset mode keeps the reset wording', async () => {
    mockReset.mockResolvedValue({ success: true, data: null, message: 'ok' })
    render(<PasswordTokenForm mode="reset" token="tok-2" />)

    expect(screen.getByRole('heading', { level: 1, name: 'Reset password' })).toBeInTheDocument()
    await fillAndSubmit(/^reset password$/i)
    await waitFor(() => expect(mockReset).toHaveBeenCalledWith('tok-2', PASSWORD, true, undefined))
    expect(await screen.findByText('Password reset')).toBeInTheDocument()
  })

  // server/docs/specs/sign-in-with-the-right-password.md, R1, R3 and R4.
  it.each(['setup', 'reset'] as const)(
    '%s names the account for the password manager',
    async (mode) => {
      mockReset.mockResolvedValue({ success: true, data: null, message: 'ok' })
      render(<PasswordTokenForm mode={mode} token="tok-9" email="né+x@example.com" />)
      const account = screen.getByLabelText('Email')
      expect(account).toHaveValue('né+x@example.com')
      expect(account).toHaveAttribute('autocomplete', 'username')
      expect(account).toHaveAttribute('readonly')
      // Before the password fields of the same form, where a manager looks.
      const form = account.closest('form')!
      const names = [...form.querySelectorAll('input:not([type=checkbox])')].map((i) =>
        i.getAttribute('autocomplete')
      )
      expect(names).toEqual(['username', 'new-password', 'new-password'])
      await fillAndSubmit(mode === 'setup' ? /^set password$/i : /^reset password$/i)
      await waitFor(() =>
        expect(mockReset).toHaveBeenCalledWith(
          'tok-9',
          PASSWORD,
          mode === 'reset',
          'né+x@example.com'
        )
      )
    }
  )

  it('has no address field when the link names none', () => {
    render(<PasswordTokenForm mode="reset" token="tok-9" />)
    expect(screen.queryByLabelText('Email')).toBeNull()
  })

  it('warns about unmeant letters and still saves the password', async () => {
    mockReset.mockResolvedValue({ success: true, data: null, message: 'ok' })
    const user = userEvent.setup()
    render(<PasswordTokenForm mode="setup" token="tok-9" />)
    const [pw, confirm] = screen.getAllByPlaceholderText(/password/i)
    const chosen = 'Mật khẩu số 2026 Ab'
    await user.type(pw, chosen)
    expect(screen.getByText(/accented or other non-English letters/)).toBeInTheDocument()
    await user.type(confirm, chosen)
    await user.click(screen.getByRole('button', { name: /^set password$/i }))
    await waitFor(() => expect(mockReset).toHaveBeenCalledWith('tok-9', chosen, false, undefined))
  })

  it('reset mode lets the person keep their API keys', async () => {
    mockReset.mockResolvedValue({ success: true, data: null, message: 'ok' })
    render(<PasswordTokenForm mode="reset" token="tok-3" />)

    const user = userEvent.setup()
    await user.click(screen.getByRole('checkbox', { name: /also revoke api keys/i }))
    await fillAndSubmit(/^reset password$/i)
    await waitFor(() => expect(mockReset).toHaveBeenCalledWith('tok-3', PASSWORD, false, undefined))
  })

  // The page reads the token from the URL after hydration, so the first render
  // has no token. The form must still submit the token that arrives later
  // (before this fix the form kept the empty first-render token and silently
  // refused to submit).
  it('submits a token that arrives after the first render', async () => {
    mockReset.mockResolvedValue({ success: true, data: null, message: 'ok' })
    const { rerender } = render(<PasswordTokenForm mode="setup" token="" />)
    rerender(<PasswordTokenForm mode="setup" token="tok-late" />)
    await fillAndSubmit(/^set password$/i)
    await waitFor(() =>
      expect(mockReset).toHaveBeenCalledWith('tok-late', PASSWORD, false, undefined)
    )
  })

  it('setup mode without a token says to ask the administrator (no self-service reset link)', () => {
    render(<PasswordTokenForm mode="setup" token="" />)
    expect(screen.getByText('This setup link does not work')).toBeInTheDocument()
    expect(screen.queryByRole('link', { name: /request a new reset link/i })).toBeNull()
    expect(screen.getByRole('link', { name: /back to sign in/i })).toHaveAttribute('href', '/login')
  })

  it('reset mode without a token offers a new reset link', () => {
    render(<PasswordTokenForm mode="reset" token="" />)
    expect(screen.getByRole('link', { name: /request a new reset link/i })).toHaveAttribute(
      'href',
      '/forgot-password'
    )
  })

  it('an expired setup link tells the user to ask for a new one', async () => {
    mockReset.mockResolvedValue({
      success: false,
      code: 'INVALID_RESET_TOKEN',
      error: 'SERVER SENTENCE token expired',
    })
    render(<PasswordTokenForm mode="setup" token="tok-3" />)
    await fillAndSubmit(/^set password$/i)
    const banner = await screen.findByRole('alert')
    expect(banner).toHaveTextContent('This setup link does not work')
    expect(banner).toHaveTextContent(/ask your administrator for a new one/i)
    // No self-service advice: a setup link only comes from an administrator.
    expect(banner).not.toHaveTextContent(/request a new one/i)
    expect(screen.queryByText(/SERVER SENTENCE/)).not.toBeInTheDocument()
    // One message: the banner, no toast on top of it (MVP v2 batch 9).
    expect(vi.mocked(toast.error)).not.toHaveBeenCalled()
  })
})

describe('PasswordTokenForm password policy', () => {
  beforeEach(() => vi.clearAllMocks())

  it('states the policy the API reports', () => {
    render(<PasswordTokenForm mode="reset" token="tok-p" />)
    expect(
      screen.getByText(
        /At least 16 characters, with an uppercase letter, a lowercase letter and a number\./
      )
    ).toBeInTheDocument()
  })

  it('refuses a password shorter than the API minimum before calling the API', async () => {
    render(<PasswordTokenForm mode="reset" token="tok-p" />)
    const user = userEvent.setup()
    const [pw, confirm] = screen.getAllByPlaceholderText(/password/i)
    await user.type(pw, 'Short1Pass')
    await user.type(confirm, 'Short1Pass')
    await user.click(screen.getByRole('button', { name: /^reset password$/i }))
    expect(
      await screen.findByText('Password must be at least 16 characters long')
    ).toBeInTheDocument()
    expect(mockReset).not.toHaveBeenCalled()
  })

  it('keeps the cursor and the typed text while it waits and after a refusal', async () => {
    let answer: (r: unknown) => void = () => {}
    mockReset.mockReturnValue(
      new Promise((resolve) => (answer = resolve as (r: unknown) => void)) as ReturnType<
        typeof resetPasswordAction
      >
    )
    const user = userEvent.setup()
    render(<PasswordTokenForm mode="setup" token="tok-1" />)
    const [pw, confirm] = screen.getAllByPlaceholderText(/password/i)
    await user.type(pw, PASSWORD)
    await user.type(confirm, `${PASSWORD}{Enter}{Enter}{Enter}`)
    await waitFor(() => expect(mockReset).toHaveBeenCalled())
    fireEvent.submit(confirm.closest('form')!)
    expect(confirm).toHaveFocus()
    expect(confirm).toBeEnabled()
    expect(confirm).toHaveAttribute('readonly')
    answer({ success: false, error: 'x', code: 'INTERNAL' })
    await screen.findByRole('alert')
    await user.keyboard('7')
    expect(confirm).toHaveValue(`${PASSWORD}7`)
    expect(mockReset).toHaveBeenCalledTimes(1)
  })

  it('keeps and sends what was typed before the page was live', async () => {
    mockReset.mockReset()
    mockReset.mockResolvedValue({ success: false, error: 'x', code: 'INTERNAL' })
    renderTypedEarly(<PasswordTokenForm mode="setup" token="tok-1" />, (page) =>
      typeInto(page, '[name="password"]', PASSWORD)
    )
    const [password, confirm] = screen.getAllByPlaceholderText(/password/i)
    await userEvent.setup().type(confirm, `${PASSWORD}{Enter}`)
    await waitFor(() => expect(mockReset).toHaveBeenCalledTimes(1))
    expect(mockReset.mock.calls[0]).toEqual(expect.arrayContaining(['tok-1', PASSWORD]))
    expect(password).toHaveValue(PASSWORD)
  })
})
