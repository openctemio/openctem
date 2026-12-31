/**
 * Sign-in reached from an invitation: the page says whose invitation it is,
 * and the person comes back to it, also with several organizations.
 */
import { render, screen, waitFor } from '@testing-library/react'
import userEvent from '@testing-library/user-event'
import { beforeEach, describe, expect, it, vi } from 'vitest'

import { useAuthProviders } from '../api/use-auth-providers'
import { useTenantSSOProviders } from '@/features/sso/api/use-sso-api'
import { navigateAfterSessionChange } from '@/lib/session-navigation'
import { LoginForm } from './login-form'

const loginAction = vi.fn()
const discover = vi.fn()
const push = vi.fn()
let search = ''
vi.mock('../actions/local-auth-actions', () => ({
  loginAction: (...a: unknown[]) => loginAction(...a),
  discoverSignInAction: (...a: unknown[]) => discover(...a),
}))
vi.mock('../api/use-auth-providers')
vi.mock('@/features/sso/api/use-sso-api')
vi.mock('./turnstile-widget', () => ({ TurnstileWidget: () => null }))
vi.mock('@/lib/session-navigation', () => ({ navigateAfterSessionChange: vi.fn() }))
vi.mock('next/navigation', () => ({
  useRouter: () => ({ push }),
  useSearchParams: () => new URLSearchParams(search),
}))

const EMAIL = 'alice@example.com'
const invited = () => render(<LoginForm redirectTo="/invitations" defaultEmail={EMAIL} />)

async function signIn() {
  await userEvent.type(screen.getByLabelText('Password'), 'a password')
  await userEvent.click(screen.getByRole('button', { name: 'Sign in' }))
}

beforeEach(() => {
  vi.clearAllMocks()
  search = ''
  discover.mockResolvedValue({ next: 'password', org: '' })
  vi.mocked(useAuthProviders).mockReturnValue({
    data: { social: { google: false, github: false, microsoft: false } },
  } as ReturnType<typeof useAuthProviders>)
  vi.mocked(useTenantSSOProviders).mockImplementation(
    (org) =>
      ({
        data: org ? [{ id: 'c1', provider: 'saml', display_name: '' }] : undefined,
      }) as ReturnType<typeof useTenantSSOProviders>
  )
})

describe('LoginForm from an invitation', () => {
  it('says for which address it is and how to go on', () => {
    invited()
    const note = screen.getByTestId('login-invitation')
    expect(note).toHaveTextContent('This invitation is for alice@example.com')
    expect(note).toHaveTextContent(/only be accepted with the account for this address/)
    expect(note).toHaveTextContent(/another address or single sign-on, sign in that way/)
  })

  it('after a registration says that an account that existed keeps its password', async () => {
    const kept = /already existed for this address keeps its password/
    const { unmount } = invited()
    expect(screen.getByTestId('login-invitation')).not.toHaveTextContent(kept)
    unmount()
    search = 'registered=1'
    loginAction.mockResolvedValue({ success: false, code: 'INVALID_CREDENTIALS' })
    invited()
    expect(screen.getByTestId('login-invitation')).toHaveTextContent(kept)
    // The same before and after a refusal: it depends on nothing the server says.
    await signIn()
    await screen.findByTestId('login-notice')
    expect(screen.getByTestId('login-invitation')).toHaveTextContent(kept)
  })

  it('shows nothing about an invitation without one, or without a proper address', () => {
    const { unmount } = render(<LoginForm redirectTo="/findings" defaultEmail={EMAIL} />)
    expect(screen.queryByTestId('login-invitation')).toBeNull()
    unmount()
    render(<LoginForm redirectTo="/invitations" defaultEmail="call 555-0100 now" />)
    expect(screen.queryByTestId('login-invitation')).toBeNull()
  })

  it('offers the single sign-on of the address, also after typing another one', async () => {
    discover.mockImplementation(async (value: string) =>
      value === 'alice@corp.example' ? { next: 'sso', org: 'corp' } : { next: 'password', org: '' }
    )
    invited()
    expect(screen.queryByRole('button', { name: 'Continue with your organization' })).toBeNull()
    const email = screen.getByLabelText('Email')
    await userEvent.clear(email)
    await userEvent.type(email, 'alice@corp.example')
    expect(
      await screen.findByRole('button', { name: 'Continue with your organization' })
    ).toBeEnabled()
    // The invitation is still the invited address's.
    expect(screen.getByTestId('login-invitation')).toHaveTextContent(EMAIL)
  })

  it('keeps the one answer for a refused sign-in: the note does not change', async () => {
    loginAction.mockResolvedValue({ success: false, code: 'INVALID_CREDENTIALS' })
    invited()
    const before = screen.getByTestId('login-invitation').textContent
    await signIn()
    const failure = await screen.findByTestId('login-notice')
    expect(failure).not.toHaveTextContent(/invitation|alice/i)
    expect(screen.getByTestId('login-invitation').textContent).toBe(before)
  })

  it('goes back to the invitation with several organizations', async () => {
    loginAction.mockResolvedValue({ success: true, requiresTenantSelection: true })
    invited()
    await signIn()
    await waitFor(() =>
      expect(navigateAfterSessionChange).toHaveBeenCalledWith('/invitations', expect.anything())
    )
    expect(push).not.toHaveBeenCalled()
  })

  it('still goes to the picker for any other page', async () => {
    loginAction.mockResolvedValue({ success: true, requiresTenantSelection: true })
    render(<LoginForm redirectTo="/findings" defaultEmail={EMAIL} />)
    await signIn()
    await waitFor(() => expect(push).toHaveBeenCalledWith('/select-tenant?next=%2Ffindings'))
  })

  // Several organizations, signing in from an AI application's request.
  it.each([
    [
      '/oauth/consent?request=0199b6a0-1c2d-7e3f-8a9b-0c1d2e3f4a5b',
      '/select-tenant?next=%2Foauth%2Fconsent%3Frequest%3D0199b6a0-1c2d-7e3f-8a9b-0c1d2e3f4a5b',
    ],
    ['https://evil.example/oauth/consent', '/select-tenant'],
  ])('takes %s through the picker', async (redirectTo, picker) => {
    loginAction.mockResolvedValue({ success: true, requiresTenantSelection: true })
    render(<LoginForm redirectTo={redirectTo} defaultEmail={EMAIL} />)
    await signIn()
    await waitFor(() => expect(push).toHaveBeenCalledWith(picker))
  })

  it('asks SAML to come back to the invitation', async () => {
    discover.mockResolvedValue({ next: 'sso', org: 'corp' })
    const assign = vi.fn()
    const real = window.location
    Object.defineProperty(window, 'location', { configurable: true, value: { ...real, assign } })
    try {
      invited()
      await userEvent.click(
        await screen.findByRole('button', { name: 'Continue with your organization' })
      )
      expect(assign).toHaveBeenCalledWith('/api/v1/auth/saml/c1/login?return=invitation')
    } finally {
      Object.defineProperty(window, 'location', { configurable: true, value: real })
    }
  })
})
