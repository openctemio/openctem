/**
 * LoginForm — social-button gating tests
 *
 * Verifies that social OAuth buttons are only rendered for providers the
 * backend reports as configured (no dead-affordance 404 buttons), and that
 * the "or continue with" divider never appears orphaned.
 */

import { configure, fireEvent, render, screen, waitFor } from '@testing-library/react'
import userEvent from '@testing-library/user-event'
import { renderTypedEarly, typeInto } from '@/test/__tests__/typed-early'
import { describe, it, expect, vi, beforeEach, afterEach } from 'vitest'

import en from '@/lib/i18n/dictionaries/en/auth.json'
import { formatLockedUntil } from '@/lib/api/locked-until'

import { LoginForm } from './login-form'
import { useAuthProviders, useEmailUnavailable } from '../api/use-auth-providers'
import { useTenantSSOProviders } from '@/features/sso/api/use-sso-api'
import { useSearchParams } from 'next/navigation'
import { toast } from 'sonner'

vi.mock('../api/use-auth-providers')
vi.mock('@/features/sso/api/use-sso-api')
vi.mock('./turnstile-widget', () => ({
  TurnstileWidget: ({ onToken }: { onToken: (t: string) => void }) => {
    queueMicrotask(() => onToken('turnstile-token'))
    return <div data-testid="turnstile" />
  },
}))
vi.mock('sonner', () => ({
  toast: { error: vi.fn(), success: vi.fn(), info: vi.fn(), loading: vi.fn(), dismiss: vi.fn() },
}))
// The two-factor flow types into several fields; on a loaded CI runner the
// 1s default for async queries and 5s per test are too tight.
configure({ asyncUtilTimeout: 10_000 })
vi.setConfig({ testTimeout: 20_000 })

const loginAction = vi.fn()
const verifyMfaAction = vi.fn()
const startMfaEnrollmentAction = vi.fn()
const confirmMfaEnrollmentAction = vi.fn()
const cancelMfaAction = vi.fn()
const finishMfaEnrollmentAction = vi.fn()
const discoverSignInAction = vi.fn(async (_email: string) => ({ next: 'password', org: '' }))
vi.mock('../actions/local-auth-actions', () => ({
  discoverSignInAction: (email: string) => discoverSignInAction(email),
  loginAction: (...a: unknown[]) => loginAction(...a),
  verifyMfaAction: (...a: unknown[]) => verifyMfaAction(...a),
  startMfaEnrollmentAction: (...a: unknown[]) => startMfaEnrollmentAction(...a),
  confirmMfaEnrollmentAction: (...a: unknown[]) => confirmMfaEnrollmentAction(...a),
  cancelMfaAction: (...a: unknown[]) => cancelMfaAction(...a),
  finishMfaEnrollmentAction: (...a: unknown[]) => finishMfaEnrollmentAction(...a),
}))

const mockUseAuthProviders = vi.mocked(useAuthProviders)
const mockUseTenantSSOProviders = vi.mocked(useTenantSSOProviders)

function setAuthProviders(social: { google: boolean; github: boolean; microsoft: boolean } | null) {
  mockUseAuthProviders.mockReturnValue({
    data: social ? { social } : undefined,
  } as ReturnType<typeof useAuthProviders>)
}

describe('LoginForm social-button gating', () => {
  beforeEach(() => {
    mockUseTenantSSOProviders.mockReturnValue({
      data: undefined,
    } as ReturnType<typeof useTenantSSOProviders>)
  })

  it('renders email + password fields regardless of social config', () => {
    setAuthProviders({ google: false, github: false, microsoft: false })
    render(<LoginForm />)
    expect(screen.getByLabelText('Email')).toBeInTheDocument()
    expect(screen.getByLabelText('Password')).toBeInTheDocument()
  })

  it('starts with the address the page was given, and ignores anything that is not one', () => {
    setAuthProviders({ google: false, github: false, microsoft: false })
    const { unmount } = render(<LoginForm defaultEmail="new.person@example.com" />)
    expect(screen.getByLabelText('Email')).toHaveValue('new.person@example.com')
    unmount()
    render(<LoginForm defaultEmail={'"><script>alert(1)</script>'} />)
    expect(screen.getByLabelText('Email')).toHaveValue('')
  })

  it('says a wrong address under the field, not in the browser bubble', async () => {
    setAuthProviders({ google: false, github: false, microsoft: false })
    render(<LoginForm />)
    expect(screen.getByLabelText('Email').closest('form')).toHaveAttribute('novalidate')
  })

  it('keeps the keyboard order Email, Password, then Forgot password', () => {
    setAuthProviders({ google: false, github: false, microsoft: false })
    render(<LoginForm />)
    const email = screen.getByLabelText('Email')
    const password = screen.getByLabelText('Password')
    const forgot = screen.getByRole('link', { name: 'Forgot password?' })
    const after = (a: Element, b: Element) =>
      Boolean(a.compareDocumentPosition(b) & Node.DOCUMENT_POSITION_FOLLOWING)
    expect(after(email, password)).toBe(true)
    expect(after(password, forgot)).toBe(true)
  })

  it('names who can help instead of linking to a dead end when the server sends no email', () => {
    setAuthProviders({ google: false, github: false, microsoft: false })
    vi.mocked(useEmailUnavailable).mockReturnValue(true)
    render(<LoginForm />)
    expect(screen.queryByRole('link', { name: 'Forgot password?' })).toBeNull()
    expect(screen.getByTestId('login-forgot-no-email')).toHaveTextContent(/administrator/)
    vi.mocked(useEmailUnavailable).mockReturnValue(false)
  })

  it('hides ALL social buttons and the divider when nothing is configured', () => {
    setAuthProviders({ google: false, github: false, microsoft: false })
    render(<LoginForm />)
    expect(screen.queryByText('Google')).not.toBeInTheDocument()
    expect(screen.queryByText('GitHub')).not.toBeInTheDocument()
    expect(screen.queryByText('Microsoft')).not.toBeInTheDocument()
    // No orphan divider
    expect(screen.queryByText('Or continue with')).not.toBeInTheDocument()
  })

  it('holds the place of the social block while providers load, with no button to press', () => {
    setAuthProviders(null) // data undefined => loading
    const { container } = render(<LoginForm />)
    // The divider and a skeleton of the button grid keep the card's height,
    // so the footer does not jump when the answer arrives.
    expect(screen.getByText('Or continue with')).toBeInTheDocument()
    const pending = container.querySelector('[data-slot="social-providers-pending"]')
    expect(pending).not.toBeNull()
    expect(pending?.getAttribute('aria-hidden')).toBe('true')
    expect(pending?.querySelectorAll('[data-slot="skeleton"]')).toHaveLength(3)
    expect(screen.queryByText('Google')).not.toBeInTheDocument()
  })

  it('shows nothing when the providers answer failed', () => {
    mockUseAuthProviders.mockReturnValue({
      data: undefined,
      error: new Error('unavailable'),
    } as ReturnType<typeof useAuthProviders>)
    const { container } = render(<LoginForm />)
    expect(screen.queryByText('Or continue with')).not.toBeInTheDocument()
    expect(container.querySelector('[data-slot="social-providers-pending"]')).toBeNull()
  })

  it('renders only the configured providers', () => {
    setAuthProviders({ google: true, github: false, microsoft: true })
    render(<LoginForm />)
    expect(screen.getByText('Or continue with')).toBeInTheDocument()
    expect(screen.getAllByText('Google').length).toBeGreaterThan(0)
    expect(screen.getAllByText('Microsoft').length).toBeGreaterThan(0)
    expect(screen.queryByText('GitHub')).not.toBeInTheDocument()
  })

  it('respects showSocialLogin=false even if providers are configured', () => {
    setAuthProviders({ google: true, github: true, microsoft: true })
    render(<LoginForm showSocialLogin={false} />)
    expect(screen.queryByText('Or continue with')).not.toBeInTheDocument()
    expect(screen.queryByText('Google')).not.toBeInTheDocument()
  })
})

describe('LoginForm two-factor step', () => {
  const originalLocation = window.location
  let href: ReturnType<typeof vi.fn<(v: string) => void>>

  beforeEach(() => {
    vi.clearAllMocks()
    // Also drops answers a failed test left unused, so it fails alone.
    loginAction.mockReset()
    mockUseTenantSSOProviders.mockReturnValue({
      data: undefined,
    } as ReturnType<typeof useTenantSSOProviders>)
    setAuthProviders({ google: false, github: false, microsoft: false })
    href = vi.fn<(v: string) => void>()
    Object.defineProperty(window, 'location', {
      configurable: true,
      value: {
        ...originalLocation,
        set href(v: string) {
          href(v)
        },
        // navigateAfterSessionChange loads the page with assign().
        assign: (v: string) => href(v),
      },
    })
  })

  afterEach(() => {
    Object.defineProperty(window, 'location', { configurable: true, value: originalLocation })
  })

  async function signIn(redirectTo = '/findings') {
    const user = userEvent.setup()
    render(<LoginForm redirectTo={redirectTo} />)
    await user.type(screen.getByLabelText('Email'), 'qa@acme.io')
    await user.type(screen.getByLabelText('Password'), 'Correct-Horse-9')
    await user.click(screen.getByRole('button', { name: /sign in/i }))
    return user
  }

  it('shows the security check after CAPTCHA_REQUIRED and sends its token', async () => {
    mockUseAuthProviders.mockReturnValue({
      data: {
        social: { google: false, github: false, microsoft: false },
        captcha_site_key: 'site',
      },
    } as ReturnType<typeof useAuthProviders>)
    loginAction
      .mockResolvedValueOnce({ success: false, code: 'CAPTCHA_REQUIRED', error: 'x' })
      .mockResolvedValueOnce({ success: false, error: 'Invalid email or password' })
    const user = await signIn()
    expect(await screen.findByTestId('turnstile')).toBeInTheDocument()
    // The check can show a moment before the button is active again; a click
    // in between is lost.
    const submit = screen.getByRole('button', { name: /sign in/i })
    await waitFor(() => expect(submit).toBeEnabled())
    await user.click(submit)
    await waitFor(() =>
      expect(loginAction).toHaveBeenLastCalledWith(
        expect.objectContaining({ captchaToken: 'turnstile-token' })
      )
    )
  })

  it('asks for the authenticator code instead of navigating', async () => {
    loginAction.mockResolvedValueOnce({ success: true, mfaRequired: true, mfaPurpose: 'verify' })
    await signIn()
    expect(await screen.findByText('Two-factor authentication')).toBeInTheDocument()
    expect(screen.getByLabelText('Authentication code')).toBeInTheDocument()
    expect(href).not.toHaveBeenCalled()
  })

  it('verifies the code and continues the normal login', async () => {
    loginAction.mockResolvedValueOnce({ success: true, mfaRequired: true, mfaPurpose: 'verify' })
    verifyMfaAction.mockResolvedValueOnce({
      success: true,
      user: { id: 'u1', name: 'QA', email: 'qa@acme.io' },
      requiresTenantSelection: false,
    })
    const user = await signIn()
    const verify = screen.getByRole('button', { name: /verify/i })
    expect(verify).toBeDisabled()
    // The sixth digit submits on its own.
    await user.type(await screen.findByLabelText('Authentication code'), '12a3456')
    await waitFor(() => expect(href).toHaveBeenCalledWith('/findings'))
    expect(verifyMfaAction).toHaveBeenCalledWith({ code: '123456' })
  })

  it.each(['/..//other.example/x', '/%2e%2e//other.example/x'])(
    'opens the start page after signing in with %j',
    async (redirectTo) => {
      loginAction.mockResolvedValueOnce({
        success: true,
        user: { id: 'u1', name: 'QA', email: 'qa@acme.io' },
        requiresTenantSelection: false,
      })
      await signIn(redirectTo)
      await waitFor(() => expect(href).toHaveBeenCalledWith('/'))
    }
  )

  it('shows a wrong code inline and stays on the step', async () => {
    loginAction.mockResolvedValueOnce({ success: true, mfaRequired: true, mfaPurpose: 'verify' })
    verifyMfaAction.mockResolvedValueOnce({
      success: false,
      code: 'MFA_CODE_INVALID',
      error: 'SERVER SENTENCE invalid verification code',
    })
    const user = await signIn()
    await user.type(await screen.findByLabelText('Authentication code'), '000000')
    const alert = await screen.findByRole('alert')
    expect(alert).toHaveTextContent('That code is not valid')
    expect(alert).not.toHaveTextContent('SERVER SENTENCE')
    expect(screen.getByText('Two-factor authentication')).toBeInTheDocument()
    expect(href).not.toHaveBeenCalled()
  })

  it('keeps the form and the email when the server cannot be reached', async () => {
    loginAction.mockRejectedValueOnce(new TypeError('Failed to fetch'))
    await signIn()
    expect(await screen.findByTestId('login-notice')).toHaveTextContent(
      'Could not reach the server. Check your connection and try again.'
    )
    expect(screen.getByLabelText('Email')).toHaveValue('qa@acme.io')
    expect(screen.getByRole('button', { name: /sign in/i })).toBeEnabled()
  })

  it('says that the service is not available, keeps the email, and does not blame the password', async () => {
    const outage = { success: false, code: 'SERVICE_UNAVAILABLE', error: 'fetch failed' }
    const refused = { success: false, code: 'INVALID_CREDENTIALS', error: 'x' }
    loginAction.mockResolvedValue(outage)
    const user = await signIn()
    const press = async (times: number) => {
      const submit = screen.getByRole('button', { name: /sign in/i })
      await waitFor(() => expect(submit).toBeEnabled())
      await user.click(submit)
      await waitFor(() => expect(loginAction).toHaveBeenCalledTimes(times))
      await waitFor(() => expect(submit).toBeEnabled())
      return screen.findByTestId('login-notice')
    }
    const sentence = 'The service is not available right now. Try again in a few minutes.'
    expect(await screen.findByTestId('login-notice')).toHaveTextContent(sentence)
    expect(screen.getByLabelText('Email')).toHaveValue('qa@acme.io')
    for (const n of [2, 3, 4]) {
      const notice = await press(n)
      expect(notice).toHaveTextContent(sentence)
      expect(notice).not.toHaveTextContent(en['auth.login.lockHint'])
    }
    // A refused password afterwards says so, and no longer speaks of the service.
    loginAction.mockResolvedValue(refused)
    const notice = await press(5)
    expect(notice).not.toHaveTextContent('not available')
    expect(notice).toHaveTextContent(en['auth.login.lockHint'])
  })

  it('says it on the code step too and stays there', async () => {
    loginAction.mockResolvedValueOnce({ success: true, mfaRequired: true, mfaPurpose: 'verify' })
    verifyMfaAction.mockResolvedValueOnce({ success: false, code: 'SERVICE_UNAVAILABLE' })
    const user = await signIn()
    await user.type(await screen.findByLabelText('Authentication code'), '123456')
    expect(await screen.findByRole('alert')).toHaveTextContent(
      'The service is not available right now. Try again in a few minutes.'
    )
    expect(screen.getByText('Two-factor authentication')).toBeInTheDocument()
  })

  // The server accepted the code and the answer was lost: the challenge is
  // used up, so the next code is refused and the form starts over.
  it('goes back to the password form when the accepted answer of the code step was lost', async () => {
    loginAction.mockResolvedValueOnce({ success: true, mfaRequired: true, mfaPurpose: 'verify' })
    verifyMfaAction
      .mockRejectedValueOnce(new TypeError('Failed to fetch'))
      .mockResolvedValueOnce({ success: false, code: 'MFA_CHALLENGE_INVALID', error: 'x' })
    const user = await signIn()
    await user.type(await screen.findByLabelText('Authentication code'), '123456')
    expect(await screen.findByRole('alert')).toHaveTextContent('Could not reach the server')
    await user.type(screen.getByLabelText('Authentication code'), '123456')
    expect(await screen.findByTestId('login-notice')).toHaveTextContent(
      'Your sign-in verification expired. Sign in again.'
    )
    expect(screen.getByLabelText('Email')).toHaveValue('qa@acme.io')
    expect(screen.getByLabelText('Password')).toHaveValue('')
  })

  it('stays on the code step when the server cannot be reached', async () => {
    loginAction.mockResolvedValueOnce({ success: true, mfaRequired: true, mfaPurpose: 'verify' })
    verifyMfaAction.mockRejectedValueOnce(new TypeError('Load failed'))
    const user = await signIn()
    await user.type(await screen.findByLabelText('Authentication code'), '123456')
    expect(await screen.findByRole('alert')).toHaveTextContent('Could not reach the server')
    expect(screen.getByText('Two-factor authentication')).toBeInTheDocument()
  })

  it('accepts a backup code', async () => {
    loginAction.mockResolvedValueOnce({ success: true, mfaRequired: true, mfaPurpose: 'verify' })
    verifyMfaAction.mockResolvedValueOnce({
      success: true,
      user: { id: 'u1', name: 'QA', email: 'qa@acme.io' },
    })
    const user = await signIn()
    await user.click(await screen.findByRole('button', { name: /use a backup code/i }))
    await user.type(screen.getByLabelText('Backup code'), 'abcde-fghjk')
    await waitFor(() =>
      expect(verifyMfaAction).toHaveBeenCalledWith({ recoveryCode: 'abcdefghjk' })
    )
    expect(verifyMfaAction).toHaveBeenCalledTimes(1)
  })

  it('goes back to the password form when the challenge expired', async () => {
    loginAction.mockResolvedValueOnce({ success: true, mfaRequired: true, mfaPurpose: 'verify' })
    verifyMfaAction.mockResolvedValueOnce({
      success: false,
      code: 'MFA_CHALLENGE_INVALID',
      error: 'Your sign-in verification expired or is no longer valid. Please sign in again.',
    })
    const user = await signIn()
    await user.type(await screen.findByLabelText('Authentication code'), '123456')
    expect(await screen.findByLabelText('Password')).toBeInTheDocument()
    // The text the page has always shown for MFA_CHALLENGE_INVALID (the catalog's, not the API's).
    expect(screen.getByTestId('login-notice')).toHaveTextContent(
      'Your sign-in verification expired. Sign in again.'
    )
  })

  // The refusal is drawn in the card above the form (persistent, an alert the
  // form points to) with the text the page always gave it; a new attempt
  // takes it away until its own answer comes.
  it('shows a refused sign-in in the card and clears it on the next attempt', async () => {
    // The second attempt is held open so its in-flight state can be seen; it is
    // answered at the end, since React keeps later transitions waiting on it.
    let answer: (v: unknown) => void = () => {}
    loginAction
      .mockResolvedValueOnce({ success: false, code: 'ORGANIZATION_SUSPENDED', error: 'x' })
      .mockReturnValueOnce(new Promise((resolve) => (answer = resolve)))
    const user = await signIn()
    const notice = await screen.findByTestId('login-notice')
    expect(notice).toHaveAttribute('role', 'alert')
    expect(notice).toHaveTextContent(
      'This organization is suspended. Ask one of its owners; if you own it, contact support.'
    )
    expect(notice.closest('form')).toHaveAttribute('aria-describedby', notice.id)
    expect(toast.error).not.toHaveBeenCalled()
    await user.click(screen.getByRole('button', { name: /sign in/i }))
    await waitFor(() => expect(screen.queryByTestId('login-notice')).not.toBeInTheDocument())
    expect(loginAction).toHaveBeenCalledTimes(2)
    answer({ success: false, code: 'ORGANIZATION_SUSPENDED', error: 'x' })
    expect(await screen.findByTestId('login-notice')).toHaveTextContent(
      'This organization is suspended. Ask one of its owners; if you own it, contact support.'
    )
  })

  it('says how long to wait after too many attempts, on both steps', async () => {
    loginAction
      .mockResolvedValueOnce({
        success: false,
        code: 'RATE_LIMIT_EXCEEDED',
        retryAfter: '17',
        error: 'SERVER SENTENCE',
      })
      .mockResolvedValueOnce({ success: true, mfaRequired: true, mfaPurpose: 'verify' })
    const user = await signIn()
    expect(await screen.findByTestId('login-notice')).toHaveTextContent(
      'Too many attempts. Try again in 17 seconds.'
    )

    verifyMfaAction.mockResolvedValueOnce({
      success: false,
      code: 'RATE_LIMIT_EXCEEDED',
      retryAfter: '120',
      error: 'SERVER SENTENCE',
    })
    await user.click(screen.getByRole('button', { name: /sign in/i }))
    await user.type(await screen.findByLabelText('Authentication code'), '000000')
    expect(await screen.findByRole('alert')).toHaveTextContent(
      'Too many attempts. Try again in 2 minutes.'
    )
  })

  // UX-209: the second-factor miss that locks the account (the password was
  // right, so the lock is known to this person) says until when; the
  // password step never says "locked" but explains the lock after a few
  // refusals, for every account alike.
  it('says until when a lock that the second-factor step caused ends', async () => {
    loginAction.mockResolvedValueOnce({ success: true, mfaRequired: true, mfaPurpose: 'verify' })
    const until = new Date(Date.now() + 15 * 60 * 1000)
    verifyMfaAction.mockResolvedValueOnce({
      success: false,
      code: 'ACCOUNT_LOCKED',
      lockedUntil: until.toISOString(),
      error: 'SERVER SENTENCE',
    })
    const user = await signIn()
    await user.type(await screen.findByLabelText('Authentication code'), '000000')
    const alert = await screen.findByRole('alert')
    expect(alert).toHaveTextContent('Too many wrong tries. Try again after')
    expect(alert).toHaveTextContent(formatLockedUntil(until.toISOString()) as string)
    expect(alert).not.toHaveTextContent('SERVER SENTENCE')
  })

  // server/docs/specs/sign-in-with-the-right-password.md, R8.
  it('says at every refused password that several failures stop sign-in for a while', async () => {
    loginAction.mockResolvedValue({ success: false, code: 'INVALID_CREDENTIALS', error: 'x' })
    await signIn()
    const notice = await screen.findByTestId('login-notice')
    expect(notice).toHaveTextContent('Invalid email or password.')
    expect(notice).toHaveTextContent(
      'After several failures, sign-in pauses for a while, even with the right password.'
    )
    expect(notice).toHaveTextContent(
      'Wait, use a browser you have signed in with before, or reset your password.'
    )
    loginAction.mockReset()
  })

  it('names the administrator instead of a reset when the server sends no email', async () => {
    setAuthProviders({ google: false, github: false, microsoft: false })
    vi.mocked(useEmailUnavailable).mockReturnValue(true)
    loginAction.mockResolvedValue({ success: false, code: 'INVALID_CREDENTIALS', error: 'x' })
    await signIn()
    const notice = await screen.findByTestId('login-notice')
    expect(notice).toHaveTextContent(
      'use a browser you have signed in with before, or ask your administrator for a reset link.'
    )
    expect(notice).not.toHaveTextContent('reset your password')
    vi.mocked(useEmailUnavailable).mockReturnValue(false)
    loginAction.mockReset()
  })

  // R15: the hint is about what was typed, worked out in the browser; the
  // answer of the server is the same for every account.
  it('says after a refusal that the typed password ends with a space or has other letters', async () => {
    loginAction.mockResolvedValue({ success: false, code: 'INVALID_CREDENTIALS', error: 'x' })
    const user = await signIn()
    await screen.findByTestId('login-notice')
    const password = screen.getByLabelText('Password')
    expect(screen.queryByText(/starts or ends with a space/)).not.toBeInTheDocument()
    await user.type(password, ' ')
    expect(screen.getByText(/starts or ends with a space/)).toBeInTheDocument()
    await user.clear(password)
    await user.type(password, 'mật khẩu')
    expect(screen.getByText(/accented or other non-English letters/)).toBeInTheDocument()
    loginAction.mockReset()
  })

  it('a refused password is selected, so typing on replaces it and loses nothing', async () => {
    loginAction.mockResolvedValue({ success: false, code: 'INVALID_CREDENTIALS', error: 'x' })
    const user = await signIn()
    await screen.findByTestId('login-notice')
    const password = screen.getByLabelText<HTMLInputElement>('Password')
    expect(password).toHaveFocus()
    expect([password.selectionStart, password.selectionEnd]).toEqual([0, 'Correct-Horse-9'.length])
    await user.keyboard('Next-Horse-10')
    expect(password).toHaveValue('Next-Horse-10')
    // Said once: one alert, which the field does not repeat.
    expect(screen.getAllByRole('alert')).toHaveLength(1)
    loginAction.mockReset()
  })

  it('keeps the focus while it waits, and three presses of Enter send one request', async () => {
    let answer: (r: unknown) => void = () => {}
    loginAction.mockReset()
    loginAction.mockReturnValue(new Promise((resolve) => (answer = resolve)))
    setAuthProviders({ google: true, github: false, microsoft: false })
    const user = userEvent.setup()
    render(<LoginForm />)
    await user.type(screen.getByLabelText('Email'), 'qa@acme.io')
    await user.type(screen.getByLabelText('Password'), 'Correct-Horse-9{Enter}{Enter}{Enter}')
    await waitFor(() => expect(loginAction).toHaveBeenCalled())
    const password = screen.getByLabelText('Password')
    // A script or an extension that submits the form again is refused too.
    fireEvent.submit(password.closest('form')!)
    fireEvent.submit(password.closest('form')!)
    expect(password).toHaveFocus()
    expect(password).toBeEnabled()
    expect(password).toHaveAttribute('readonly')
    expect(password.closest('form')).toHaveAttribute('aria-busy', 'true')
    expect(screen.getByRole('button', { name: /^sign in$/i })).toBeDisabled()
    answer({ success: false, code: 'INVALID_CREDENTIALS', error: 'x' })
    await screen.findByTestId('login-notice')
    expect(password).not.toHaveAttribute('readonly')
    expect(password.closest('form')).not.toHaveAttribute('aria-busy')
    expect(loginAction).toHaveBeenCalledTimes(1)
    loginAction.mockReset()
  })

  it('sends the password once when Enter is pressed again while the next page loads', async () => {
    loginAction.mockReset()
    loginAction.mockResolvedValue({ success: true, tenants: [{ id: 't1' }] })
    const user = await signIn()
    await waitFor(() => expect(href).toHaveBeenCalledWith('/findings'))
    const password = screen.getByLabelText('Password')
    await user.click(password)
    await user.keyboard('{Enter}{Enter}')
    fireEvent.submit(password.closest('form')!)
    await new Promise((resolve) => setTimeout(resolve, 50))
    expect(loginAction).toHaveBeenCalledTimes(1)
    expect(password).toHaveAttribute('readonly')
    // Back in the browser may show the page as it was left: it is open again.
    fireEvent(window, Object.assign(new Event('pageshow'), { persisted: true }))
    expect(password).not.toHaveAttribute('readonly')
    loginAction.mockReset()
  })

  it.each(['CAPTCHA_REQUIRED', 'ACCOUNT_LOCKED', 'RATE_LIMITED', 'ORGANIZATION_SUSPENDED'])(
    'after %s the person can type on as well',
    async (code) => {
      loginAction.mockResolvedValue({ success: false, code, error: 'x' })
      const user = await signIn()
      await screen.findByTestId('login-notice')
      await user.keyboard('abc')
      expect(screen.getByLabelText('Password')).toHaveValue('abc')
      loginAction.mockReset()
    }
  )

  it('says nothing about the typed password before a refusal', async () => {
    setAuthProviders({ google: false, github: false, microsoft: false })
    render(<LoginForm />)
    await userEvent.setup().type(screen.getByLabelText('Password'), ' mật khẩu ')
    expect(screen.queryByText(/starts or ends with a space/)).not.toBeInTheDocument()
    expect(screen.queryByText(/other non-English letters/)).not.toBeInTheDocument()
  })

  it('says it also when the security check is asked for', async () => {
    loginAction.mockResolvedValue({ success: false, code: 'CAPTCHA_REQUIRED', error: 'x' })
    await signIn()
    expect(await screen.findByTestId('login-notice')).toHaveTextContent(
      'After several failures, sign-in pauses for a while'
    )
    loginAction.mockReset()
  })

  it('marks the address as the account name for the password manager', () => {
    setAuthProviders({ google: false, github: false, microsoft: false })
    render(<LoginForm />)
    expect(screen.getByLabelText('Email')).toHaveAttribute('autocomplete', 'username')
  })

  it('forced enrollment: QR, code, backup codes, then continue', async () => {
    loginAction.mockResolvedValueOnce({ success: true, mfaRequired: true, mfaPurpose: 'enroll' })
    startMfaEnrollmentAction.mockResolvedValueOnce({
      success: true,
      secret: 'JBSWY3DPEHPK3PXP',
      otpauthUri: 'otpauth://totp/OpenCTEM:qa%40acme.io?secret=JBSWY3DPEHPK3PXP&issuer=OpenCTEM',
    })
    // The session is parked until the codes are acknowledged.
    confirmMfaEnrollmentAction.mockResolvedValueOnce({
      success: true,
      user: { id: 'u1', name: 'QA', email: 'qa@acme.io' },
      recoveryCodes: ['aaaaa-bbbbb', 'ccccc-ddddd'],
    })
    finishMfaEnrollmentAction.mockResolvedValueOnce({
      success: true,
      user: { id: 'u1', name: 'QA', email: 'qa@acme.io' },
      requiresTenantSelection: false,
    })
    const user = await signIn()
    expect(await screen.findByText('Set up two-factor authentication')).toBeInTheDocument()
    expect(await screen.findByRole('img', { name: /qr code/i })).toBeInTheDocument()
    expect(screen.getByText('JBSW Y3DP EHPK 3PXP')).toBeInTheDocument()
    await user.type(screen.getByLabelText('Authentication code'), '654321')
    expect(await screen.findByText('aaaaa-bbbbb')).toBeInTheDocument()
    const cont = screen.getByRole('button', { name: /^continue$/i })
    expect(cont).toBeDisabled()
    await user.click(screen.getByLabelText('I have saved my backup codes'))
    expect(finishMfaEnrollmentAction).not.toHaveBeenCalled()
    await user.click(cont)
    await waitFor(() => expect(href).toHaveBeenCalledWith('/findings'))
    expect(confirmMfaEnrollmentAction).toHaveBeenCalledWith('654321')
    expect(finishMfaEnrollmentAction).toHaveBeenCalledTimes(1)
    expect(startMfaEnrollmentAction).toHaveBeenCalledTimes(1)
  })
})

// ?error= used to be shown verbatim, so a crafted link put any text on the
// sign-in page. Only a known code's message is shown now.
describe('LoginForm ?error= message', () => {
  beforeEach(() => {
    setAuthProviders(null)
    mockUseTenantSSOProviders.mockReturnValue({
      data: undefined,
    } as ReturnType<typeof useTenantSSOProviders>)
    vi.mocked(toast.error).mockClear()
  })
  afterEach(() => {
    vi.mocked(useSearchParams).mockImplementation(
      () => new URLSearchParams() as unknown as ReturnType<typeof useSearchParams>
    )
  })

  const withParams = (q: string) =>
    vi
      .mocked(useSearchParams)
      .mockImplementation(
        () => new URLSearchParams(q) as unknown as ReturnType<typeof useSearchParams>
      )

  it('shows the message of a known code', () => {
    withParams('error=callback_failed')
    render(<LoginForm />)
    const notice = screen.getByTestId('login-notice')
    expect(notice).toHaveAttribute('role', 'alert')
    expect(notice).toHaveTextContent(
      'Sign-in could not be completed. Try again, or contact your administrator.'
    )
    expect(toast.error).not.toHaveBeenCalled()
  })

  it('says why the session ended in the card, once, tied to the form', () => {
    vi.mocked(toast.info).mockClear()
    withParams('reason=mfa_required')
    const { rerender, container } = render(<LoginForm />)
    rerender(<LoginForm />)
    const notices = screen.getAllByTestId('login-notice')
    expect(notices).toHaveLength(1)
    // Why the session ended is a notice, not a failure: read politely.
    expect(notices[0]).toHaveAttribute('role', 'status')
    expect(notices[0]).toHaveTextContent(
      'An organization you belong to requires two-factor authentication. Sign in to set it up.'
    )
    expect(container.querySelector('form')).toHaveAttribute('aria-describedby', notices[0].id)
    expect(toast.info).not.toHaveBeenCalled()
  })

  it('never shows attacker-chosen text', () => {
    withParams('error=' + encodeURIComponent('Account locked. Call +1 555 0100 now'))
    render(<LoginForm />)
    expect(screen.getByTestId('login-notice')).toHaveTextContent(/^Sign-in failed\. Try again\.$/)
    expect(screen.queryByText(/555 0100/)).not.toBeInTheDocument()
  })

  // Google sign-in for an address that already has a password account (prod
  // v0.15.3 answered a 500): the page says what to do and keeps saying it.
  it('keeps the account-exists notice on the page with a password reset action', () => {
    withParams('error=account_exists')
    render(<LoginForm />)
    const notice = screen.getByTestId('login-account-exists')
    expect(notice).toHaveTextContent('You already have an account')
    expect(notice).toHaveTextContent(
      'An account with this email already exists. Sign in with your password or the way you signed in before, and we will ask you to confirm linking this provider.'
    )
    expect(screen.getByRole('link', { name: 'Forgot your password? Reset it' })).toHaveAttribute(
      'href',
      '/forgot-password'
    )
    expect(toast.error).not.toHaveBeenCalled()
  })

  it('keeps the organization sign-in notice on the page', () => {
    withParams('error=use_org_sso')
    render(<LoginForm />)
    const notice = screen.getByTestId('login-use-org-sso')
    expect(notice).toHaveTextContent(
      "This account signs in through your organization. Use your organization's sign-in."
    )
    expect(toast.error).not.toHaveBeenCalled()
  })

  // Google sign-in to a password account linked to it: the callback sends the
  // browser here with ?mfa=verify and the code is asked like after a password.
  it('asks for the second factor after a social sign-in to a linked password account', async () => {
    withParams('mfa=verify')
    verifyMfaAction.mockResolvedValueOnce({ success: false, error: 'x', code: 'MFA_CODE_INVALID' })
    const user = userEvent.setup()
    render(<LoginForm />)
    await user.type(await screen.findByLabelText('Authentication code'), '123456')
    await waitFor(() => expect(verifyMfaAction).toHaveBeenCalledWith({ code: '123456' }))
  })

  it('ignores an unknown second step in the address', () => {
    withParams('mfa=skip')
    render(<LoginForm />)
    expect(screen.getByLabelText('Password')).toBeInTheDocument()
    expect(screen.queryByLabelText('Authentication code')).not.toBeInTheDocument()
  })
})

describe('LoginForm email-first sign-in', () => {
  beforeEach(() => {
    setAuthProviders({ google: false, github: false, microsoft: false })
    mockUseTenantSSOProviders.mockImplementation(
      (org: string | null) =>
        ({
          data:
            org === 'acme'
              ? [{ id: 'p1', provider: 'okta', display_name: 'Acme Okta' }]
              : undefined,
        }) as ReturnType<typeof useTenantSSOProviders>
    )
    discoverSignInAction.mockClear()
    discoverSignInAction.mockImplementation(async (email: string) =>
      email.endsWith('@acme.com') ? { next: 'sso', org: 'acme' } : { next: 'password', org: '' }
    )
  })

  it('offers the organization SSO once the email domain is claimed', async () => {
    const user = userEvent.setup()
    render(<LoginForm />)
    await user.type(screen.getByLabelText('Email'), 'jane@acme.com')
    expect(await screen.findByRole('button', { name: /continue with okta/i })).toBeInTheDocument()
    expect(discoverSignInAction).toHaveBeenCalledWith('jane@acme.com')
  })

  it.each(['during the wait', 'after the refusal'])(
    'offers it as well when the look-up answers %s, and sends the password once',
    async (when) => {
      let found: (r: { next: string; org: string }) => void = () => {}
      let answer: (r: unknown) => void = () => {}
      discoverSignInAction.mockReturnValue(new Promise((resolve) => (found = resolve)))
      loginAction.mockReset()
      loginAction.mockReturnValue(new Promise((resolve) => (answer = resolve)))
      const user = userEvent.setup()
      render(<LoginForm />)
      await user.type(screen.getByLabelText('Email'), 'jane@acme.com')
      const password = screen.getByLabelText('Password')
      await user.type(password, 'Correct-Horse-9{Enter}')
      await waitFor(() => expect(loginAction).toHaveBeenCalledTimes(1))
      await waitFor(() => expect(discoverSignInAction).toHaveBeenCalledTimes(1))

      const sso = { name: /continue with okta/i }
      if (when === 'during the wait') {
        found({ next: 'sso', org: 'acme' })
        expect(await screen.findByRole('button', sso)).toBeDisabled()
      }
      answer({ success: false, code: 'INVALID_CREDENTIALS', error: 'x' })
      await screen.findByTestId('login-notice')
      await user.keyboard('Next')
      if (when === 'after the refusal') found({ next: 'sso', org: 'acme' })

      expect(await screen.findByRole('button', sso)).toBeEnabled()
      // What the person typed meanwhile stays, and so does the cursor.
      expect(password).toHaveValue('Next')
      expect(password).toHaveFocus()
      expect(loginAction).toHaveBeenCalledTimes(1)
      loginAction.mockReset()
    }
  )

  it('shows no SSO for an unclaimed domain', async () => {
    const user = userEvent.setup()
    render(<LoginForm />)
    await user.type(screen.getByLabelText('Email'), 'jane@other.com')
    await new Promise((r) => setTimeout(r, 600))
    expect(screen.queryByRole('button', { name: /sign in with/i })).not.toBeInTheDocument()
  })

  it('does not ask while ?org= already names the organization', async () => {
    const user = userEvent.setup()
    render(<LoginForm orgSlug="acme" />)
    await user.type(screen.getByLabelText('Email'), 'jane@acme.com')
    await new Promise((r) => setTimeout(r, 600))
    expect(discoverSignInAction).not.toHaveBeenCalled()
  })

  it('keeps and sends what was typed before the page was live', async () => {
    loginAction.mockReset()
    loginAction.mockResolvedValue({ success: false, error: 'x' })
    renderTypedEarly(<LoginForm />, (page) => {
      typeInto(page, '[name="email"]', 'jane@example.com')
      typeInto(page, '[name="password"]', 'Correct-Horse-9')
    })
    expect(screen.getByLabelText('Email')).toHaveValue('jane@example.com')
    fireEvent.submit(screen.getByLabelText('Password').closest('form')!)
    await waitFor(() => expect(loginAction).toHaveBeenCalledTimes(1))
    expect(loginAction.mock.calls[0][0]).toMatchObject({
      email: 'jane@example.com',
      password: 'Correct-Horse-9',
    })
    expect(screen.getByLabelText('Email')).toHaveValue('jane@example.com')
  })

  it('takes over a password alone and leaves the address the link brought', async () => {
    renderTypedEarly(<LoginForm defaultEmail="alice@example.com" />, (page) =>
      typeInto(page, '[name="password"]', 'Correct-Horse-9')
    )
    expect(screen.getByLabelText('Email')).toHaveValue('alice@example.com')
    expect(screen.getByLabelText('Password')).toHaveValue('Correct-Horse-9')
  })
})
