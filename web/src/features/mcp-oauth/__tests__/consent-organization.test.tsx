/** Changing the organization on the consent page: a refusal is never silent. */
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest'
import { fireEvent, render, screen, waitFor } from '@testing-library/react'

import { I18nProvider } from '@/context/i18n-provider'

import { ConsentView } from '../components/consent-view'

// jsdom has no layout; the list asks to scroll its active row into view.
Element.prototype.scrollIntoView = vi.fn()

const REQUEST_ID = '0199b6a0-1c2d-7e3f-8a9b-0c1d2e3f4a5b'
const PAGE = encodeURIComponent(`/oauth/consent?request=${REQUEST_ID}`)

const acme = { id: 't1', slug: 'acme', name: 'Acme', role: 'member' }
const nova = { id: 't2', slug: 'nova', name: 'Nova', role: 'member' }
const tenant = {
  currentTenant: acme,
  tenants: [acme, nova],
  loadTenants: vi.fn(),
  switchTeam: vi.fn(),
  isSwitching: false,
}
vi.mock('@/context/tenant-provider', () => ({ useTenant: () => tenant }))
vi.mock('@/features/ai-access/api/use-ai-access', () => ({
  useOwnAccess: () => ({
    data: { role: 'use', can_change: false },
    error: undefined,
    isLoading: false,
    mutate: vi.fn(),
  }),
  useChangeAccess: () => vi.fn(),
}))
vi.mock('@/hooks/use-my-user-id', () => ({ useMyUserId: () => 'me' }))
const signOutOrSay = vi.fn()
vi.mock('@/lib/sign-out', () => ({ signOutOrSay: (to: string) => signOutOrSay(to) }))
const tenantChangedTo = vi.fn()
const notifyTenantChanged = vi.fn()
vi.mock('@/lib/tenant-epoch', async (original) => ({
  ...(await original<typeof import('@/lib/tenant-epoch')>()),
  tenantChangedTo: () => tenantChangedTo(),
  notifyTenantChanged: () => notifyTenantChanged(),
}))

const consent = {
  id: REQUEST_ID,
  client_name: 'Desk Assistant',
  client_id: 'https://assistant.example/oauth/client.json',
  client_kind: 'metadata_document',
  client_host: 'assistant.example',
  redirect_host: '127.0.0.1',
  redirect_uri: 'http://127.0.0.1:33418/callback',
  loopback_only: false,
  verified: true,
  scopes: [
    {
      scope: 'mcp:findings.read',
      title: 'Read findings',
      write: false,
      granted: true,
      not_allowed: false,
    },
  ],
  expires_at: '2099-01-01T00:00:00Z',
}

const assign = vi.fn()
const fetchFn = vi.fn()

beforeEach(() => {
  tenant.switchTeam.mockReset()
  signOutOrSay.mockReset()
  notifyTenantChanged.mockReset()
  tenantChangedTo.mockReset()
  assign.mockReset()
  fetchFn.mockReset()
  fetchFn.mockImplementation(async () => new Response(JSON.stringify(consent)))
  vi.stubGlobal('fetch', fetchFn)
  Object.defineProperty(window, 'location', {
    value: { ...window.location, assign },
    writable: true,
  })
})
afterEach(() => vi.unstubAllGlobals())

const show = async () => {
  render(
    <I18nProvider locale="en">
      <ConsentView requestId={REQUEST_ID} />
    </I18nProvider>
  )
  await screen.findByRole('button', { name: /^Allow/ })
}

const choose = (name: RegExp) => {
  fireEvent.click(screen.getByRole('button', { name: 'Organization' }))
  fireEvent.click(screen.getByRole('option', { name }))
}

const refuse = async (code: string) => {
  tenant.switchTeam.mockRejectedValue(Object.assign(new Error('refused'), { code }))
  await show()
  choose(/Nova/)
}

const noAllow = () => {
  expect(screen.queryByRole('button', { name: /^Allow/ })).not.toBeInTheDocument()
  expect(screen.getByRole('button', { name: 'Cancel' })).toBeInTheDocument()
  // Nothing is allowed here, so there is no address to bring to another machine.
  expect(screen.queryByText('Is the application on another machine?')).not.toBeInTheDocument()
  // The chooser names the organization that was refused.
  expect(screen.getByRole('button', { name: 'Organization' })).toHaveTextContent('Nova')
}

describe('an organization that refuses to open', () => {
  it('asks for its own sign-in and comes back to this request', async () => {
    await refuse('SSO_REQUIRED')
    expect(await screen.findByText('Nova needs you to sign in through it')).toBeInTheDocument()
    noAllow()
    fireEvent.click(screen.getByRole('button', { name: 'Sign in' }))
    expect(signOutOrSay).toHaveBeenCalledWith(`/login?org=nova&returnTo=${PAGE}`)
  })

  it('sends a person without two-factor to set it up and back', async () => {
    await refuse('MFA_ENROLLMENT_REQUIRED')
    expect(await screen.findByText('Nova needs two-factor sign-in')).toBeInTheDocument()
    noAllow()
    fireEvent.click(screen.getByRole('button', { name: 'Turn on two-factor sign-in' }))
    expect(assign).toHaveBeenCalledWith(expect.stringContaining(`next=${PAGE}`))
    expect(assign).toHaveBeenCalledWith(expect.stringContaining('org=t2'))
  })

  it('asks for the person’s own sign-in', async () => {
    await refuse('OWN_SIGN_IN_REQUIRED')
    expect(await screen.findByText('Nova needs your own sign-in')).toBeInTheDocument()
    noAllow()
    fireEvent.click(screen.getByRole('button', { name: 'Sign in' }))
    expect(signOutOrSay).toHaveBeenCalledWith(`/login?returnTo=${PAGE}`)
  })

  it('says it cannot be opened for any other refusal, with no action', async () => {
    await refuse('SOMETHING_ELSE')
    expect(
      await screen.findByText(
        'Nova cannot be opened right now. Choose another one or ask your administrator.'
      )
    ).toBeInTheDocument()
    noAllow()
    expect(screen.queryByRole('button', { name: 'Sign in' })).not.toBeInTheDocument()
  })

  it('goes back to the request when the open organization is chosen again', async () => {
    await refuse('SSO_REQUIRED')
    await screen.findByText('Nova needs you to sign in through it')
    choose(/Acme/)
    expect(await screen.findByRole('button', { name: /^Allow/ })).toBeInTheDocument()
    expect(screen.getByText('Is the application on another machine?')).toBeInTheDocument()
    expect(screen.queryByText('Nova needs you to sign in through it')).not.toBeInTheDocument()
  })
})

describe('the organization changed in another tab', () => {
  it('says so, follows the new organization and waits for another press', async () => {
    fetchFn.mockImplementation(async (input: RequestInfo | URL) =>
      String(input).endsWith('/approve')
        ? new Response(JSON.stringify({ code: 'ORGANIZATION_MISMATCH', message: 'x' }), {
            status: 409,
          })
        : new Response(JSON.stringify(consent))
    )
    tenantChangedTo.mockReturnValue('t2')
    await show()
    fireEvent.click(screen.getByRole('button', { name: /^Allow/ }))
    expect(
      await screen.findByText(
        'The organization was changed in another tab. Check the name, then press Allow.'
      )
    ).toBeInTheDocument()
    await waitFor(() => expect(notifyTenantChanged).toHaveBeenCalled())
    expect(assign).not.toHaveBeenCalled()
  })
})

describe('the page names the organization', () => {
  it('on the button, and says what changing it does', async () => {
    await show()
    expect(screen.getByRole('button', { name: 'Allow for Acme' })).toBeInTheDocument()
    expect(
      screen.getByText(/^Desk Assistant sees only Acme\. Changing it here also changes your other/)
    ).toBeInTheDocument()
  })

  it('without a chooser or that note for a person of one organization', async () => {
    const all = tenant.tenants
    tenant.tenants = [acme]
    try {
      await show()
      expect(screen.getByRole('button', { name: 'Allow for Acme' })).toBeInTheDocument()
      expect(screen.queryByRole('button', { name: 'Organization' })).not.toBeInTheDocument()
      expect(screen.queryByText(/also changes your other/)).not.toBeInTheDocument()
    } finally {
      tenant.tenants = all
    }
  })

  it('on the page that says a terminal is connected', async () => {
    fetchFn.mockImplementation(async (input: RequestInfo | URL) =>
      String(input).endsWith('/approve')
        ? new Response(JSON.stringify({ redirect_to: '' }))
        : new Response(JSON.stringify(consent))
    )
    await show()
    fireEvent.click(screen.getByRole('button', { name: /^Allow/ }))
    expect(await screen.findByText('Desk Assistant is connected to Acme')).toBeInTheDocument()
  })
})
