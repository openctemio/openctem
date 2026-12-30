/**
 * Before the browser goes to a sign-in page an organization entered, the person
 * sees who chose it and where it is.
 */
import { render, screen, waitFor } from '@testing-library/react'
import userEvent from '@testing-library/user-event'
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest'

import { en, vi as vi_ } from '@/lib/i18n/dictionaries'
import { PUBLIC_ROUTES } from '@/lib/middleware/config'
import { useTenantSSOProviders } from '@/features/sso/api/use-sso-api'
import { useAuthProviders } from '../api/use-auth-providers'
import { LoginForm } from './login-form'
import { SamlLeavingPage } from './saml-leaving-page'

const initiateSSOLogin = vi.hoisted(() => vi.fn())
const post = vi.hoisted(() => vi.fn())
vi.mock('@/features/sso/actions/sso-auth-actions', () => ({ initiateSSOLogin }))
vi.mock('@/lib/api/client', async (orig) => ({
  ...(await orig<typeof import('@/lib/api/client')>()),
  post,
}))
vi.mock('../api/use-auth-providers')
vi.mock('@/features/sso/api/use-sso-api')
vi.mock('./turnstile-widget', () => ({ TurnstileWidget: () => null }))

const LEAVE = { organization: 'acme', host: 'login.example.com' }
const assign = vi.fn()
const replace = vi.fn()
const realLocation = window.location

beforeEach(() => {
  for (const f of [assign, replace, initiateSSOLogin, post]) f.mockReset()
  Object.defineProperty(window, 'location', {
    configurable: true,
    value: { ...realLocation, assign, replace },
  })
  vi.mocked(useAuthProviders).mockReturnValue({
    data: { social: {} },
  } as ReturnType<typeof useAuthProviders>)
  vi.mocked(useTenantSSOProviders).mockReturnValue({
    data: [{ id: 'p1', provider: 'okta', display_name: '' }],
  } as ReturnType<typeof useTenantSSOProviders>)
})
afterEach(() => {
  Object.defineProperty(window, 'location', { configurable: true, value: realLocation })
})

const expectPage = async () => {
  expect(
    await screen.findByRole('heading', { level: 1, name: 'You are leaving OpenCTEM' })
  ).toBeInTheDocument()
  // The name stands between isolates, so its direction ends with it.
  expect(
    screen.getByText('\u2068acme\u2069 chose this sign-in page. OpenCTEM does not run it.')
  ).toBeInTheDocument()
  expect(screen.getByText('login.example.com')).toBeInTheDocument()
  expect(assign).not.toHaveBeenCalled()
  expect(replace).not.toHaveBeenCalled()
}

describe('leaving for a sign-in page an organization entered', () => {
  it('has English and Vietnamese text and opens without a session', () => {
    for (const key of ['title', 'body', 'bodyUnnamed', 'address', 'warning', 'continue']) {
      expect((en as Record<string, string>)[`auth.leave.${key}`], key).toBeTruthy()
      expect((vi_ as Record<string, string>)[`auth.leave.${key}`], key).toBeTruthy()
    }
    expect(PUBLIC_ROUTES).toContain('/leave')
  })

  it('stops the sign-in form at the page, then goes on', async () => {
    initiateSSOLogin
      .mockResolvedValueOnce({ ok: true, leave: LEAVE })
      .mockResolvedValueOnce({ ok: true, url: 'https://login.example.com/authorize' })
    const user = userEvent.setup({ delay: null })
    render(<LoginForm orgSlug="acme" />)
    await user.click(screen.getByRole('button', { name: /okta/i }))
    await expectPage()
    expect(initiateSSOLogin).toHaveBeenLastCalledWith('okta', 'acme', '/', false, false)

    await user.click(screen.getByRole('button', { name: 'Continue to login.example.com' }))
    await waitFor(() => expect(assign).toHaveBeenCalledWith('https://login.example.com/authorize'))
    expect(initiateSSOLogin).toHaveBeenLastCalledWith('okta', 'acme', '/', false, true)
  })

  it('goes back to the sign-in form', async () => {
    initiateSSOLogin.mockResolvedValueOnce({ ok: true, leave: LEAVE })
    const user = userEvent.setup({ delay: null })
    render(<LoginForm orgSlug="acme" />)
    await user.click(screen.getByRole('button', { name: /okta/i }))
    await expectPage()
    await user.click(screen.getByRole('button', { name: 'Back to sign in' }))
    expect(screen.getByRole('button', { name: /okta/i })).toBeEnabled()
  })

  it('shows the page for SAML and keeps the way back', async () => {
    post
      .mockResolvedValueOnce({ leave: LEAVE })
      .mockResolvedValueOnce({ url: 'https://login.example.com/sso' })
    const user = userEvent.setup({ delay: null })
    render(<SamlLeavingPage connection="a/b" reauth invitation />)
    await expectPage()
    const address = '/api/v1/auth/saml/a%2Fb/login?reauth=1&return=invitation'
    expect(post).toHaveBeenLastCalledWith(address, { confirmed: false })
    await user.click(screen.getByRole('button', { name: 'Continue to login.example.com' }))
    await waitFor(() => expect(replace).toHaveBeenCalledWith('https://login.example.com/sso'))
    expect(post).toHaveBeenLastCalledWith(address, { confirmed: true })
  })

  it('keeps the sentence in order whatever the name holds', async () => {
    // An override and closers that would leave a plain isolate early.
    post.mockResolvedValueOnce({
      leave: { organization: 'Acme\u2069\u202e\u2069 egap', host: 'login.example.com' },
    })
    render(<SamlLeavingPage connection="c1" />)
    expect(
      await screen.findByText(
        '\u2068Acme egap\u2069 chose this sign-in page. OpenCTEM does not run it.'
      )
    ).toBeInTheDocument()
  })

  it('gives a long address in full, on the page and on the button', async () => {
    const host = `${'a-long-part.'.repeat(12)}example.com:8443`
    post.mockResolvedValueOnce({ leave: { host } })
    render(<SamlLeavingPage connection="c1" />)
    expect((await screen.findByRole('definition')).textContent).toBe(host)
    expect(screen.getByRole('button', { name: `Continue to ${host}` })).toBeInTheDocument()
  })

  it('goes back to the invitation the person came from, else to the sign-in page', async () => {
    for (const [invitation, page] of [
      [true, '/invitations'],
      [false, '/login'],
    ] as const) {
      assign.mockReset()
      post.mockResolvedValueOnce({ leave: LEAVE })
      const { unmount } = render(<SamlLeavingPage connection="c1" invitation={invitation} />)
      await userEvent.click(await screen.findByRole('button', { name: /^Back to/ }))
      expect(assign).toHaveBeenCalledWith(page)
      unmount()
    }
  })

  it('names nobody when the API gives no name, whatever the address says', async () => {
    post.mockResolvedValueOnce({ leave: { host: 'login.example.com' } })
    const { container } = render(<SamlLeavingPage connection="c1" org="Example Corp" />)
    expect(
      await screen.findByText('An organization chose this sign-in page. OpenCTEM does not run it.')
    ).toBeInTheDocument()
    expect(post).toHaveBeenCalledWith('/api/v1/auth/saml/c1/login?org=Example%20Corp', {
      confirmed: false,
    })
    expect(container).not.toHaveTextContent('Example Corp')
  })

  it('goes to the sign-in page when SAML cannot start, or answers no https address', async () => {
    for (const answer of [
      () => Promise.reject(new Error('refused')),
      () => Promise.resolve({ url: 'javascript:alert(1)' }),
    ]) {
      replace.mockReset()
      post.mockReset()
      post.mockImplementationOnce(answer)
      const { unmount } = render(<SamlLeavingPage connection="c1" />)
      await waitFor(() => expect(replace).toHaveBeenCalledWith('/login?error=saml_failed'))
      unmount()
    }
  })
})
