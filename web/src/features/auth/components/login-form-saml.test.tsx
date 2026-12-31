/**
 * An organization whose single sign-on is SAML gets a button on the sign-in
 * page; it visits the connection's login address (full page).
 */
import { render, screen, waitFor } from '@testing-library/react'
import userEvent from '@testing-library/user-event'
import { describe, it, expect, vi, beforeEach, afterEach } from 'vitest'

import { LoginForm } from './login-form'
import { useAuthProviders } from '../api/use-auth-providers'
import { useTenantSSOProviders } from '@/features/sso/api/use-sso-api'

const initiateSSOLogin = vi.fn()
vi.mock('@/features/sso/actions/sso-auth-actions', () => ({
  initiateSSOLogin: (...a: unknown[]) => initiateSSOLogin(...a),
}))
vi.mock('../api/use-auth-providers')
vi.mock('@/features/sso/api/use-sso-api')
vi.mock('./turnstile-widget', () => ({ TurnstileWidget: () => null }))
vi.mock('sonner', () => ({
  toast: { error: vi.fn(), success: vi.fn(), info: vi.fn(), loading: vi.fn(), dismiss: vi.fn() },
}))

const endCurrentSession = vi.hoisted(() => vi.fn())
vi.mock('@/features/auth/actions/local-auth-actions', async (orig) => ({
  ...(await orig<typeof import('@/features/auth/actions/local-auth-actions')>()),
  endCurrentSessionAction: endCurrentSession,
}))

const assign = vi.fn()
const realLocation = window.location
const CONNECTION = '0b6f8f0e-1111-4222-8333-444455556666'

describe('LoginForm SAML sign-in', () => {
  beforeEach(() => {
    assign.mockReset()
    endCurrentSession.mockReset()
    endCurrentSession.mockResolvedValue(true)
    initiateSSOLogin.mockReset()
    Object.defineProperty(window, 'location', {
      configurable: true,
      value: { ...realLocation, assign },
    })
    vi.mocked(useAuthProviders).mockReturnValue({
      data: { social: { google: false, github: false, microsoft: false } },
    } as ReturnType<typeof useAuthProviders>)
    vi.mocked(useTenantSSOProviders).mockReturnValue({
      data: [{ id: CONNECTION, provider: 'saml', display_name: '' }],
    } as ReturnType<typeof useTenantSSOProviders>)
  })
  afterEach(() => {
    Object.defineProperty(window, 'location', { configurable: true, value: realLocation })
  })

  it('shows a single sign-on button and visits the connection login address', async () => {
    const user = userEvent.setup({ delay: null })
    render(<LoginForm orgSlug="acme" />)
    await user.click(screen.getByRole('button', { name: 'Continue with your organization' }))
    expect(assign).toHaveBeenCalledWith(`/api/v1/auth/saml/${CONNECTION}/login?org=acme`)
    expect(initiateSSOLogin).not.toHaveBeenCalled()
    expect(endCurrentSession).not.toHaveBeenCalled()
  })

  it('asks the identity provider to authenticate again in step-up mode', async () => {
    const user = userEvent.setup({ delay: null })
    render(<LoginForm orgSlug="acme" reauth />)
    await user.click(screen.getByRole('button', { name: 'Continue with your organization' }))
    await waitFor(() =>
      expect(assign).toHaveBeenCalledWith(`/api/v1/auth/saml/${CONNECTION}/login?reauth=1&org=acme`)
    )
    // SAML answers past the web app: the former session ends before leaving.
    expect(endCurrentSession).toHaveBeenCalledTimes(1)
  })

  it('encodes the connection key in the address', async () => {
    vi.mocked(useTenantSSOProviders).mockReturnValue({
      data: [{ id: 'a/b?c', provider: 'saml', display_name: '' }],
    } as ReturnType<typeof useTenantSSOProviders>)
    const user = userEvent.setup({ delay: null })
    render(<LoginForm orgSlug="acme" />)
    await user.click(screen.getByRole('button', { name: 'Continue with your organization' }))
    expect(assign).toHaveBeenCalledWith('/api/v1/auth/saml/a%2Fb%3Fc/login?org=acme')
  })
})
