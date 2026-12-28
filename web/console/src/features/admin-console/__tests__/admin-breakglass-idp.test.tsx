import { describe, it, expect, vi, beforeEach } from 'vitest'
import { render, screen } from '@testing-library/react'
import userEvent from '@testing-library/user-event'

const changePassword = vi.fn()
const save = vi.fn()
vi.mock('@console/features/admin-console/api/use-admin-session', () => ({
  adminChangePassword: (...a: unknown[]) => changePassword(...a),
}))
vi.mock('@console/features/admin-console/api/use-platform-idp', () => ({
  savePlatformIdP: (...a: unknown[]) => save(...a),
  deletePlatformIdP: vi.fn(),
}))
vi.mock('sonner', () => ({ toast: { success: vi.fn(), error: vi.fn() } }))

// jsdom has no ResizeObserver; Radix's Switch measures itself with one.
globalThis.ResizeObserver ??= class {
  constructor(callback: ResizeObserverCallback) {
    void callback
  }
  observe() {}
  unobserve() {}
  disconnect() {}
} as unknown as typeof ResizeObserver

import { ChangePasswordGate } from '@console/features/admin-console/components/change-password-gate'
import {
  PlatformIdPForm,
  parseList,
  toInput,
} from '@console/features/admin-console/components/platform-idp-form'
import {
  isNavigableURL,
  rememberNext,
  safeConsolePath,
  takeRememberedNext,
} from '@console/features/admin-console/lib/console-navigation'
import type { PlatformIdP } from '@console/features/admin-console/types'

const admin = { id: '1', email: 'root@x.io', name: 'Root', role: 'super_admin' as const }

describe('temporary password gate', () => {
  beforeEach(() => vi.clearAllMocks())

  it('refuses mismatched passwords without calling the API', async () => {
    const user = userEvent.setup()
    render(<ChangePasswordGate admin={admin} />)
    await user.type(screen.getByLabelText('Temporary password'), 'Temp-Pass-1!')
    await user.type(screen.getByLabelText('New password'), 'New-Pass-123')
    await user.type(screen.getByLabelText('Confirm new password'), 'New-Pass-124')
    await user.click(screen.getByRole('button', { name: 'Change password' }))
    expect(await screen.findByText('The new passwords do not match.')).toBeInTheDocument()
    expect(changePassword).not.toHaveBeenCalled()
  })

  it('changes the password and sends the administrator to the console sign-in', async () => {
    changePassword.mockResolvedValueOnce(undefined)
    const replace = vi.fn()
    const original = window.location
    Object.defineProperty(window, 'location', {
      configurable: true,
      value: {
        ...original,
        replace,
      },
    })
    const user = userEvent.setup()
    render(<ChangePasswordGate admin={admin} />)
    await user.type(screen.getByLabelText('Temporary password'), 'Temp-Pass-1!')
    await user.type(screen.getByLabelText('New password'), 'New-Pass-123')
    await user.type(screen.getByLabelText('Confirm new password'), 'New-Pass-123')
    await user.click(screen.getByRole('button', { name: 'Change password' }))
    await vi.waitFor(() => expect(replace).toHaveBeenCalledWith('/login'))
    expect(changePassword).toHaveBeenCalledWith('Temp-Pass-1!', 'New-Pass-123')
    Object.defineProperty(window, 'location', { configurable: true, value: original })
  })
})

const configured: PlatformIdP = {
  configured: true,
  enabled: true,
  display_name: 'Contoso SSO',
  issuer: 'https://login.contoso.example',
  client_id: 'console',
  has_client_secret: true,
  redirect_uri: 'https://console.example/login/callback',
  scopes: ['openid', 'email'],
  require_idp: false,
  trusted_acr_values: [],
  trusted_amr_values: [],
  token_endpoint: 'https://login.contoso.example/token',
  authorization_endpoint: 'https://login.contoso.example/authorize',
  jwks_uri: 'https://login.contoso.example/jwks',
  token_endpoint_auth_method: 'client_secret_basic',
}

describe('admin sign-in (platform IdP) form', () => {
  beforeEach(() => vi.clearAllMocks())

  it('never sends an empty secret, so the stored one is kept', () => {
    const input = toInput({
      enabled: true,
      displayName: ' SSO ',
      issuer: 'https://idp',
      clientID: 'c',
      clientSecret: '',
      redirectURI: 'https://console/cb',
      scopes: 'openid, email profile',
      requireIdP: false,
      trustedACR: '',
      trustedAMR: 'hwk',
    })
    expect(input).not.toHaveProperty('client_secret')
    expect(input.display_name).toBe('SSO')
    expect(input.scopes).toEqual(['openid', 'email', 'profile'])
    expect(input.trusted_acr_values).toEqual([])
    expect(input.trusted_amr_values).toEqual(['hwk'])
    expect(parseList(' a ,b  c,, ')).toEqual(['a', 'b', 'c'])
  })

  it('does not offer "require IdP" without a break-glass super admin', () => {
    render(<PlatformIdPForm idp={configured} hasBreakGlass={false} onSaved={vi.fn()} />)
    expect(screen.getByRole('switch', { name: 'Require the identity provider' })).toBeDisabled()
    expect(
      screen.getByText('Add an active emergency access platform owner first (Administrators).')
    ).toBeInTheDocument()
  })

  it('asks for confirmation before requiring the IdP, then saves', async () => {
    save.mockResolvedValueOnce(configured)
    const onSaved = vi.fn()
    const user = userEvent.setup()
    render(<PlatformIdPForm idp={configured} hasBreakGlass onSaved={onSaved} />)
    expect(screen.getByLabelText('Client secret')).toHaveAttribute(
      'placeholder',
      'Stored. Leave empty to keep it.'
    )
    await user.click(screen.getByRole('switch', { name: 'Require the identity provider' }))
    await user.click(screen.getByRole('button', { name: /Save changes/ }))
    expect(save).not.toHaveBeenCalled()
    await user.click(await screen.findByRole('button', { name: 'Require it' }))
    await vi.waitFor(() => expect(save).toHaveBeenCalledTimes(1))
    expect(save.mock.calls[0][0]).toMatchObject({ require_idp: true, issuer: configured.issuer })
    expect(save.mock.calls[0][0]).not.toHaveProperty('client_secret')
    expect(onSaved).toHaveBeenCalled()
  })

  it('shows the API error when discovery fails', async () => {
    const { AdminApiError } = await import('@console/lib/admin-api/client')
    save.mockRejectedValueOnce(
      new AdminApiError("could not read the issuer's OpenID configuration", 400)
    )
    const user = userEvent.setup()
    render(<PlatformIdPForm idp={configured} hasBreakGlass onSaved={vi.fn()} />)
    // Nothing to save at rest: the save bar shows once a value changes.
    expect(screen.queryByRole('button', { name: /Save changes/ })).toBeNull()
    await user.type(screen.getByLabelText('Client secret'), 'new-secret')
    await user.click(screen.getByRole('button', { name: /Save changes/ }))
    expect(
      await screen.findByText("could not read the issuer's OpenID configuration")
    ).toBeInTheDocument()
  })

  it.each([
    ['IDP_HOST_BLOCKED', /Settings > Private networks/],
    ['IDP_HOST_NOT_FOUND', /was not found\. Check its spelling/],
  ])('names the next step when the issuer cannot be read (%s)', async (code, text) => {
    const { AdminApiError } = await import('@console/lib/admin-api/client')
    save.mockRejectedValueOnce(new AdminApiError('server words', 400, code))
    const user = userEvent.setup()
    render(<PlatformIdPForm idp={configured} hasBreakGlass onSaved={vi.fn()} />)
    await user.type(screen.getByLabelText('Client secret'), 'new-secret')
    await user.click(screen.getByRole('button', { name: /Save changes/ }))
    expect(await screen.findByText(text)).toBeInTheDocument()
    expect(screen.queryByText('server words')).toBeNull()
  })
})

describe('console navigation helpers', () => {
  it.each([
    ['/', '/'],
    ['/organizations', '/organizations'],
    ['/organizations/org-1?tab=users', '/organizations/org-1?tab=users'],
    ['//evil.example/organizations', '/'],
    ['https://evil.example/organizations', '/'],
    ['/organizations\\@evil.example', '/'],
    ['/%2F%2Fevil.example', '/%2F%2Fevil.example'],
    ['/login', '/'],
    ['/login/callback?code=x', '/'],
    ['organizations', '/'],
    [null, '/'],
  ])('safeConsolePath(%s) = %s', (raw, want) => {
    expect(safeConsolePath(raw)).toBe(want)
  })

  // Whatever is given, the value returned is a path of this console: read
  // again as an address, it names the same site.
  it.each([
    ['/..//other.example/a'],
    ['/.//other.example'],
    ['/users/..//other.example'],
    ['/%2e%2e//other.example'],
    ['/%2E%2E//other.example'],
    ['/users/%2e%2E//other.example?x=1'],
    ['/..///other.example'],
    ['/\t/other.example'],
    ['/\n/other.example'],
    ['/..\t//other.example'],
    ['/../\n/other.example'],
    ['/login/..//other.example'],
  ])('safeConsolePath(%j) opens the overview', (raw) => {
    expect(safeConsolePath(raw)).toBe('/')
  })

  it.each([
    ['/users', '/users'],
    ['/organizations/org-1/', '/organizations/org-1/'],
    ['/audit?from=2026-01-01&q=a%2Fb', '/audit?from=2026-01-01&q=a%2Fb'],
    ['/audit?path=/../x//y', '/audit?path=/../x//y'],
    ['/organizations/../users?tab=roles', '/users?tab=roles'],
    ['/organizations//org-1', '/organizations//org-1'],
  ])('safeConsolePath(%j) stays a console path', (raw, want) => {
    const got = safeConsolePath(raw)
    expect(got).toBe(want)
    expect(new URL(got, 'https://console.example').origin).toBe('https://console.example')
  })

  it('the target kept for the round trip to the identity provider is a console path', () => {
    rememberNext('/audit?q=1')
    expect(takeRememberedNext()).toBe('/audit?q=1')
    rememberNext('/..//other.example')
    expect(takeRememberedNext()).toBe('/')
    window.sessionStorage.setItem('openctem.admin.next', '/..//other.example')
    expect(takeRememberedNext()).toBe('/')
  })

  it('only navigates to http(s) authorization URLs', () => {
    expect(isNavigableURL('https://idp.example/authorize')).toBe(true)
    expect(isNavigableURL('javascript:alert(1)')).toBe(false)
    expect(isNavigableURL('data:text/html,x')).toBe(false)
    expect(isNavigableURL('/relative')).toBe(false)
  })
})
