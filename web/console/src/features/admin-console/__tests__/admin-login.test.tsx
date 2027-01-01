import { describe, it, expect, vi, beforeEach, afterEach } from 'vitest'
import { fireEvent, render, screen, waitFor } from '@testing-library/react'
import userEvent from '@testing-library/user-event'
import { renderTypedEarly, typeInto } from '@/test/__tests__/typed-early'

const signIn = vi.fn()
const verify = vi.fn()
const idpInfo = vi.fn()
const idpStart = vi.fn()
vi.mock('@console/features/admin-console/api/use-admin-session', () => ({
  adminSignIn: (...a: unknown[]) => signIn(...a),
  adminVerifyMFA: (...a: unknown[]) => verify(...a),
  adminIdPInfo: (...a: unknown[]) => idpInfo(...a),
  adminIdPStart: (...a: unknown[]) => idpStart(...a),
}))

const emailUnavailable = vi.fn(() => false)
vi.mock('@/features/auth/api/use-auth-providers', () => ({
  useEmailUnavailable: () => emailUnavailable(),
  useAuthProviders: (_c: unknown, enabled?: boolean) => ({
    data: enabled ? { captcha_site_key: 'site' } : undefined,
  }),
}))
vi.mock('@/features/auth/components/turnstile-widget', () => ({
  TurnstileWidget: ({ onToken }: { onToken: (t: string) => void }) => (
    <button type="button" onClick={() => onToken('tok')}>
      solve-captcha
    </button>
  ),
}))

import AdminSignInPage from '@console/app/login/page'
import { AdminApiError } from '@console/lib/admin-api/client'

const originalLocation = window.location

/** Replaces window.location so navigations can be observed. */
function stubLocation(search: string) {
  const nav = { href: vi.fn(), replace: vi.fn(), assign: vi.fn() }
  Object.defineProperty(window, 'location', {
    configurable: true,
    value: {
      ...originalLocation,
      search,
      replace: nav.replace,
      assign: nav.assign,
      set href(v: string) {
        nav.href(v)
      },
    },
  })
  return nav
}

describe('Admin console sign-in (its own, no tenant session)', () => {
  beforeEach(() => {
    vi.clearAllMocks()
    idpInfo.mockResolvedValue({ enabled: false })
  })
  afterEach(() => {
    Object.defineProperty(window, 'location', { configurable: true, value: originalLocation })
  })

  async function signInWith(email: string, password: string) {
    const user = userEvent.setup()
    render(<AdminSignInPage />)
    await user.type(screen.getByLabelText('Email'), email)
    await user.type(screen.getByLabelText('Password'), password)
    await user.click(screen.getByRole('button', { name: 'Continue' }))
    return user
  }

  it('asks for the email and password, then the code', async () => {
    stubLocation('')
    signIn.mockResolvedValueOnce({ status: 'mfa_required' })
    await signInWith('ops@acme.io', 'Secret-pass-1')
    expect(signIn).toHaveBeenCalledWith('ops@acme.io', 'Secret-pass-1', undefined)
    // The sign-in page has one heading, on both steps.
    expect(screen.getByRole('heading', { level: 1, name: 'Platform administration' })).toBeVisible()
    expect(await screen.findByLabelText('Code from your authenticator app')).toBeInTheDocument()
    expect(screen.queryByLabelText('Password')).not.toBeInTheDocument()
    expect(screen.queryByRole('img', { name: /QR code/ })).not.toBeInTheDocument()
  })

  it('shows the QR code and setup key on first use', async () => {
    stubLocation('')
    signIn.mockResolvedValueOnce({
      status: 'mfa_enrollment_required',
      otpauth_uri: 'otpauth://totp/OpenCTEM%20Admin:ops@acme.io?secret=ABCDEFGH&issuer=OpenCTEM',
      secret: 'ABCDEFGHIJKLMNOP',
    })
    await signInWith('ops@acme.io', 'Secret-pass-1')
    expect(await screen.findByRole('img', { name: /QR code/ })).toBeInTheDocument()
    expect(screen.getByText('ABCD EFGH IJKL MNOP')).toBeInTheDocument()
  })

  it('after a wrong first code, says which entry of the app to use', async () => {
    stubLocation('')
    signIn.mockResolvedValueOnce({
      status: 'mfa_enrollment_required',
      otpauth_uri: 'otpauth://totp/OpenCTEM%20Admin:ops@example.com?secret=ABCDEFGH',
      secret: 'ABCDEFGHIJKLMNOP',
    })
    verify.mockRejectedValueOnce(new AdminApiError('Invalid or expired verification code', 401))
    const user = await signInWith('ops@example.com', 'Secret-pass-1')
    expect(await screen.findByRole('link', { name: 'Open in authenticator app' })).toHaveAttribute(
      'href',
      expect.stringMatching(/^otpauth:/)
    )
    await user.type(screen.getByLabelText('Code from your authenticator app'), '000000')
    expect(await screen.findByRole('alert')).toHaveTextContent(
      'If your app has two entries for "OpenCTEM Admin: ops@example.com", use the newest one'
    )
  })

  it('one answer for a wrong password, and the password is cleared', async () => {
    const nav = stubLocation('')
    signIn.mockRejectedValueOnce(new AdminApiError('Wrong email or password', 401))
    await signInWith('ops@acme.io', 'nope')
    expect(await screen.findByText('Wrong email or password.')).toBeInTheDocument()
    expect(screen.getByLabelText('Password')).toHaveValue('')
    expect(nav.replace).not.toHaveBeenCalled()
    expect(nav.href).not.toHaveBeenCalled()
  })

  // server/docs/specs/sign-in-with-the-right-password.md, R8.
  it.each([
    [false, 'or reset your password.'],
    [true, 'or ask your administrator for a reset link.'],
  ])('says after a refusal that failures pause sign-in (no email: %s)', async (noEmail, end) => {
    stubLocation('')
    emailUnavailable.mockReturnValue(noEmail)
    signIn.mockRejectedValueOnce(new AdminApiError('Wrong email or password', 401))
    await signInWith('ops@acme.io', 'nope')
    const hint = await screen.findByTestId('sign-in-pause-hint')
    expect(hint).toHaveTextContent('After several failures, sign-in pauses for a while')
    expect(hint).toHaveTextContent(end)
    emailUnavailable.mockReturnValue(false)
  })

  it('says after a refusal that the password typed again ends with a space', async () => {
    stubLocation('')
    signIn.mockRejectedValueOnce(new AdminApiError('Wrong email or password', 401))
    const user = await signInWith('ops@acme.io', 'nope ')
    expect(await screen.findByText('Wrong email or password.')).toBeInTheDocument()
    await user.type(screen.getByLabelText('Password'), 'nope ')
    expect(screen.getByText(/starts or ends with a space/)).toBeInTheDocument()
  })

  it('shows the security check when the API asks for it and sends its token', async () => {
    stubLocation('')
    signIn.mockRejectedValueOnce(new AdminApiError('check', 403, 'CAPTCHA_REQUIRED'))
    const user = await signInWith('ops@acme.io', 'Secret-pass-1')
    await user.click(await screen.findByRole('button', { name: 'solve-captcha' }))
    signIn.mockResolvedValueOnce({ status: 'mfa_required' })
    await user.type(screen.getByLabelText('Password'), 'Secret-pass-1')
    await user.click(screen.getByRole('button', { name: 'Continue' }))
    expect(signIn).toHaveBeenLastCalledWith('ops@acme.io', 'Secret-pass-1', 'tok')
  })

  it('explains a refusal from the API', async () => {
    stubLocation('')
    signIn.mockRejectedValueOnce(
      new AdminApiError('This account is not a platform administrator', 403)
    )
    await signInWith('member@acme.io', 'Secret-pass-1')
    expect(
      await screen.findByText('This account is not a platform administrator')
    ).toBeInTheDocument()
    expect(screen.queryByLabelText('Verification code')).not.toBeInTheDocument()
  })

  it('says how long to wait after too many attempts, on both steps', async () => {
    stubLocation('')
    const tooMany = (retryAfter?: string) =>
      new AdminApiError('slow down', 429, 'RATE_LIMIT_EXCEEDED', undefined, retryAfter)
    signIn.mockRejectedValueOnce(tooMany('17')).mockResolvedValueOnce({ status: 'mfa_required' })
    const user = await signInWith('ops@acme.io', 'Secret-pass-1')
    expect(
      await screen.findByText('Too many attempts. Try again in 17 seconds.')
    ).toBeInTheDocument()

    await user.type(screen.getByLabelText('Password'), 'Secret-pass-1')
    await user.click(screen.getByRole('button', { name: 'Continue' }))
    verify.mockRejectedValueOnce(tooMany('120'))
    await user.type(await screen.findByLabelText('Code from your authenticator app'), '123456')
    expect(
      await screen.findByText('Too many attempts. Try again in 2 minutes.')
    ).toBeInTheDocument()
  })

  it('shows the API error for a wrong code and lets the admin retry or start over', async () => {
    stubLocation('')
    signIn.mockResolvedValueOnce({ status: 'mfa_required' })
    verify.mockRejectedValueOnce(new AdminApiError('Invalid or expired verification code', 401))
    const user = await signInWith('ops@acme.io', 'Secret-pass-1')
    await user.type(await screen.findByLabelText('Code from your authenticator app'), '000000')
    await user.click(screen.getByRole('button', { name: 'Continue' }))
    expect(await screen.findByText('Invalid or expired verification code')).toBeInTheDocument()
    expect(screen.getByLabelText('Code from your authenticator app')).toHaveValue('')
    await user.click(screen.getByRole('button', { name: 'Sign in with a different account' }))
    expect(screen.getByLabelText('Password')).toBeInTheDocument()
  })

  it('only follows ?next= into the console (no open redirect)', async () => {
    const nav = stubLocation('?next=https://evil.example')
    signIn.mockResolvedValueOnce({ status: 'mfa_required' })
    verify.mockResolvedValueOnce({
      id: '1',
      email: 'ops@acme.io',
      name: 'Ops',
      role: 'super_admin',
    })
    const user = await signInWith('ops@acme.io', 'Secret-pass-1')
    await user.type(await screen.findByLabelText('Code from your authenticator app'), '123456')
    await user.click(screen.getByRole('button', { name: 'Continue' }))
    await vi.waitFor(() => expect(nav.href).toHaveBeenCalled())
    expect(nav.href).toHaveBeenCalledWith('/')
  })

  it('offers the administrators identity provider next to the password form', async () => {
    const nav = stubLocation('?next=/organizations')
    idpInfo.mockResolvedValueOnce({ enabled: true, display_name: 'Contoso SSO' })
    idpStart.mockResolvedValueOnce({ authorization_url: 'https://idp.example/authorize?x=1' })
    const user = userEvent.setup()
    render(<AdminSignInPage />)
    const button = await screen.findByRole('button', { name: 'Sign in with Contoso SSO' })
    expect(screen.getByLabelText('Password')).toBeInTheDocument()
    await user.click(button)
    await vi.waitFor(() =>
      expect(nav.assign).toHaveBeenCalledWith('https://idp.example/authorize?x=1')
    )
    expect(window.sessionStorage.getItem('openctem.admin.next')).toBe('/organizations')
  })

  it('never navigates to a non-http authorization URL', async () => {
    const nav = stubLocation('')
    idpInfo.mockResolvedValueOnce({ enabled: true, display_name: 'SSO' })
    idpStart.mockResolvedValueOnce({ authorization_url: 'javascript:alert(1)' })
    const user = userEvent.setup()
    render(<AdminSignInPage />)
    await user.click(await screen.findByRole('button', { name: 'Sign in with SSO' }))
    await vi.waitFor(() => expect(idpStart).toHaveBeenCalled())
    expect(nav.assign).not.toHaveBeenCalled()
  })

  it('points to the identity provider after any refused password sign-in', async () => {
    stubLocation('')
    idpInfo.mockResolvedValueOnce({ enabled: true, display_name: 'Contoso SSO' })
    // One answer for every refusal: the API does not say the password was right.
    signIn.mockRejectedValueOnce(new AdminApiError('Wrong email or password', 401))
    await signInWith('ops@acme.io', 'Secret-pass-1')
    expect(
      await screen.findByText(/Administrators sign in with the identity provider/)
    ).toBeInTheDocument()
    expect(
      screen.getAllByRole('button', { name: 'Sign in with Contoso SSO' }).length
    ).toBeGreaterThan(0)
    expect(screen.queryByLabelText('Verification code')).not.toBeInTheDocument()
  })

  it.each(['Enter', 'the button'])(
    'after a refusal the next password is typed at once, sent with %s',
    async (how) => {
      let refuse: (e: unknown) => void = () => {}
      signIn.mockReset()
      signIn.mockReturnValue(new Promise((_, reject) => (refuse = reject)))
      const user = userEvent.setup()
      render(<AdminSignInPage />)
      await user.type(screen.getByLabelText('Email'), 'admin@example.com')
      const password = screen.getByLabelText('Password')
      await user.type(password, 'Wrong-Horse-9')
      if (how === 'Enter') await user.keyboard('{Enter}{Enter}{Enter}')
      else await user.click(screen.getByRole('button', { name: 'Continue' }))
      await waitFor(() => expect(signIn).toHaveBeenCalled())
      fireEvent.submit(password.closest('form')!)
      // Read-only while it waits: no letter is taken and then thrown away.
      if (how === 'Enter') await user.keyboard('lost')
      expect(password).toHaveValue('Wrong-Horse-9')
      refuse(new AdminApiError('Wrong email or password', 401))
      await screen.findByRole('alert')
      await user.keyboard('Next-Horse-10')
      expect(password).toHaveValue('Next-Horse-10')
      expect(signIn).toHaveBeenCalledTimes(1)
      signIn.mockReset()
    }
  )

  it('keeps and sends what was typed before the page was live', async () => {
    signIn.mockResolvedValue({ status: 'mfa_required' })
    renderTypedEarly(<AdminSignInPage />, (page) => {
      typeInto(page, 'input[type="email"]', 'admin@example.com')
      typeInto(page, 'input[type="password"]', 'Correct-Horse-9')
    })
    expect(screen.getByLabelText('Email')).toHaveValue('admin@example.com')
    await userEvent.setup().click(screen.getByRole('button', { name: 'Continue' }))
    expect(signIn).toHaveBeenCalledWith('admin@example.com', 'Correct-Horse-9', undefined)
  })
})
