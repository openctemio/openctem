import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest'
import { act, render, screen } from '@testing-library/react'
import userEvent from '@testing-library/user-event'

const adminFetch = vi.hoisted(() => vi.fn())
vi.mock('@console/lib/admin-api/client', () => ({
  adminFetch,
  AdminApiError: class extends Error {},
}))

import { POLL_MS } from '@console/features/saml/lib/use-saml-test'
import type { IdentityProvider } from '@/features/sso/types/sso.types'
import { OidcSignInTest } from '../components/oidc-sign-in-test'
import { oidcTestGap, type OidcTestDraft, type OidcTestResult } from '../lib/oidc-test'

const GUID = '11111111-2222-3333-4444-555555555555'
const draft: OidcTestDraft = {
  provider: 'entra_id',
  client_id: 'client',
  client_secret: 'typed',
  tenant_identifier: GUID,
  allowed_domains: ['example.com'],
}
const saved = { tenant_identifier: GUID } as IdentityProvider

describe('oidcTestGap', () => {
  it('asks for the secret again when the directory is not the stored one', () => {
    const noSecret = { ...draft, client_secret: '' }
    expect(oidcTestGap(draft, undefined)).toBeNull()
    expect(oidcTestGap(noSecret, undefined)).toBe('values')
    expect(oidcTestGap(noSecret, { tenant_identifier: ` ${GUID.toUpperCase()} ` })).toBeNull()
    expect(oidcTestGap(noSecret, { tenant_identifier: 'other' })).toBe('secret')
    expect(oidcTestGap({ ...draft, tenant_identifier: 'common' }, saved)).toBe('values')
    expect(oidcTestGap({ ...draft, provider: 'okta', tenant_identifier: '' }, saved)).toBe('values')
  })
})

describe('OidcSignInTest', () => {
  const submit = vi.fn()
  let action = ''
  beforeEach(() => {
    vi.useFakeTimers({ shouldAdvanceTime: true })
    adminFetch.mockReset()
    const doc = document.implementation.createHTMLDocument('')
    doc.body.innerHTML =
      '<form method="post" data-app-origin="https://app.example.com"><input type="hidden" name="token"></form>'
    Object.defineProperty(doc, 'readyState', { value: 'complete' })
    vi.stubGlobal(
      'open',
      vi.fn(() => ({
        closed: false,
        close: vi.fn(),
        opener: window,
        location: { pathname: '/saml-test-window' },
        document: doc,
      }))
    )
    submit.mockReset()
    vi.spyOn(HTMLFormElement.prototype, 'submit').mockImplementation(function (
      this: HTMLFormElement
    ) {
      action = this.action
      submit(this.querySelector('input')?.value)
    })
  })
  afterEach(() => {
    vi.useRealTimers()
    vi.unstubAllGlobals()
    vi.restoreAllMocks()
  })

  function answer(
    result: Partial<OidcTestResult>,
    url = 'https://app.example.com/api/v1/auth/sso-test/entra_id'
  ) {
    adminFetch.mockImplementation(async (_path: string, init?: { method?: string }) =>
      init?.method === 'POST' ? { test_id: 't1', url, token: 'tok' } : { test_id: 't1', ...result }
    )
  }

  async function run() {
    const user = userEvent.setup({ advanceTimers: vi.advanceTimersByTime })
    await user.click(screen.getByRole('button', { name: 'Test sign-in' }))
    await act(async () => {
      await vi.advanceTimersByTimeAsync(POLL_MS + 100)
    })
  }

  it('tests the values in the form and says who signed in', async () => {
    answer({
      status: 'passed',
      email: 'ana@example.com',
      domain: 'example.com',
      domain_verified: true,
    })
    render(<OidcSignInTest tenantId="o1" draft={draft} saved={undefined} />)
    await run()
    expect(adminFetch).toHaveBeenCalledWith('/tenants/o1/sso/identity-provider-tests', {
      method: 'POST',
      body: draft,
    })
    expect(submit).toHaveBeenCalledWith('tok')
    expect(action).toBe('https://app.example.com/api/v1/auth/sso-test/entra_id')
    expect(await screen.findByText('Signed in as ana@example.com')).toHaveClass('text-success')
    expect(screen.getByText('The domain example.com is verified.')).toBeInTheDocument()
  })

  it.each<[Partial<OidcTestResult>, RegExp]>([
    [{ reason: 'client_refused' }, /secret is wrong/],
    [{ reason: 'email_unverified' }, /xms_edov/],
    [{ reason: 'invalid_token', detail: 'issuer' }, /another directory/],
    [{ reason: 'provider_refused', detail: 'access_denied' }, /assigned to the app/],
    [{ reason: 'domain_not_allowed' }, /not allowed/],
    [{ reason: 'internal' }, /server log/],
  ])('names the fix for %o', async (result, text) => {
    answer({ status: 'failed', ...result })
    render(<OidcSignInTest tenantId="o1" draft={draft} saved={undefined} />)
    await run()
    expect(await screen.findByTestId('oidc-test-failed')).toHaveTextContent(text)
  })

  it('posts the token to the app only, never to another address', async () => {
    answer({ status: 'pending' }, 'https://evil.example.org/api/v1/auth/sso-test/entra_id')
    render(<OidcSignInTest tenantId="o1" draft={draft} saved={undefined} />)
    await run()
    expect(submit).not.toHaveBeenCalled()
  })

  it('an old result is not shown for changed values', async () => {
    answer({ status: 'passed', email: 'ana@example.com' })
    const view = render(<OidcSignInTest tenantId="o1" draft={draft} saved={undefined} />)
    await run()
    view.rerender(
      <OidcSignInTest tenantId="o1" draft={{ ...draft, client_id: 'x' }} saved={undefined} />
    )
    expect(screen.queryByText('Signed in as ana@example.com')).toBeNull()
    expect(screen.getByText(/values changed since this test/)).toBeInTheDocument()
  })

  it('cannot start while a value is missing', () => {
    render(
      <OidcSignInTest tenantId="o1" draft={{ ...draft, client_secret: '' }} saved={undefined} />
    )
    expect(screen.getByRole('button', { name: 'Test sign-in' })).toBeDisabled()
    expect(screen.getByText('Fill in the values above first.')).toBeInTheDocument()
  })
})
