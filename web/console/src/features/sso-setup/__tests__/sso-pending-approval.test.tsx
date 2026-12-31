import { beforeEach, describe, expect, it, vi } from 'vitest'
import { render, screen, waitFor } from '@testing-library/react'
import userEvent from '@testing-library/user-event'

const state = vi.hoisted(() => ({
  providers: [] as Record<string, unknown>[],
  pending: [] as Record<string, unknown>[],
  closed: [] as Record<string, unknown>[],
  update: vi.fn(),
}))
const copy = vi.hoisted(() => vi.fn().mockResolvedValue(true))

vi.mock('@/lib/clipboard', () => ({ copyToClipboard: copy }))
vi.mock('@console/features/saml/api/use-saml-config', () => ({
  usePendingSSOChanges: () => ({
    data: { changes: state.pending, closed: state.closed },
    mutate: vi.fn(),
  }),
}))
vi.mock('@console/features/sso/api/use-org-identity-providers', () => ({
  useOrgIdentityProviders: () => ({
    data: state.providers,
    appUrl: 'https://app.example.com',
    mutate: vi.fn(),
  }),
  createOrgIdentityProvider: vi.fn(),
  updateOrgIdentityProvider: state.update,
  deleteOrgIdentityProvider: vi.fn(),
}))

import { IdentityProvidersPanel } from '@console/features/sso/components/identity-providers-panel'
import { PendingSSOChangesNotice } from '@console/features/sso-approvals/components/pending-sso-changes-notice'

const change = (over: Record<string, unknown>) => ({
  id: 'c1',
  kind: 'idp_create',
  status: 'pending',
  summary: 'add the Microsoft Entra ID identity provider',
  payload: { provider: 'entra_id' },
  expires_at: '2099-01-01T00:00:00Z',
  ...over,
})
const WAITING = "Waiting for an owner's approval"
const row = (name: RegExp) => screen.getByRole('button', { name })

beforeEach(() => {
  state.providers = []
  state.pending = []
  state.closed = []
  state.update.mockReset().mockResolvedValue({})
  copy.mockClear()
})

describe('a provider whose client secret cannot be read', () => {
  beforeEach(() => {
    state.providers = [
      {
        id: 'p1',
        provider: 'okta',
        is_active: true,
        display_name: 'x',
        client_id: 'y',
        client_secret_unreadable: true,
      },
    ]
  })

  it('is not shown as active, and says what to do', async () => {
    render(<IdentityProvidersPanel tenantId="o1" organization="Example Corp" canManage />)
    expect(row(/^Okta/)).toHaveTextContent('Needs client secret')
    expect(row(/^Okta/)).not.toHaveTextContent('Active')
    await userEvent.click(row(/^Okta/))
    expect(screen.getByRole('alert')).toHaveTextContent('Enter the client secret again and save.')
    expect(screen.getByPlaceholderText('Leave empty to keep current')).toHaveAccessibleDescription(
      /cannot be read/
    )
  })

  it('says so to an administrator who cannot change it', async () => {
    render(<IdentityProvidersPanel tenantId="o1" organization="Example Corp" canManage={false} />)
    await userEvent.click(row(/^Okta/))
    expect(screen.getByText('Stored, but cannot be read')).toBeInTheDocument()
  })
})

describe('removing a provider', () => {
  it('says that open sessions continue and the settings are deleted', async () => {
    state.providers = [
      { id: 'p1', provider: 'okta', is_active: true, display_name: 'x', client_id: 'y' },
    ]
    render(<IdentityProvidersPanel tenantId="o1" organization="Example Corp" canManage />)
    await userEvent.click(row(/^Okta/))
    await userEvent.click(screen.getByRole('button', { name: 'Remove' }))
    const dialog = screen.getByRole('alertdialog')
    expect(dialog).toHaveTextContent('Open sessions continue; "Turn off now" ends them')
    expect(dialog).toHaveTextContent('Its stored settings are deleted')
    expect(dialog).toHaveTextContent('check they have another way first')
  })
})

describe("a provider that waits for an owner's approval", () => {
  it('says so, never "Not set up"', () => {
    state.pending = [change({})]
    render(<IdentityProvidersPanel tenantId="o1" organization="Example Corp" canManage />)
    expect(row(/^Microsoft Entra ID/)).toHaveTextContent(WAITING)
    expect(row(/^Microsoft Entra ID/)).not.toHaveTextContent('Not set up')
    expect(row(/^Okta/)).toHaveTextContent('Not set up')
    expect(row(/^Okta/)).not.toHaveTextContent(WAITING)
  })

  it('keeps the state of the provider in use beside a waiting change', () => {
    state.providers = [
      { id: 'p1', provider: 'okta', is_active: true, display_name: 'x', client_id: 'y' },
    ]
    state.pending = [change({ kind: 'idp_update', payload: { target_provider: 'okta' } })]
    render(<IdentityProvidersPanel tenantId="o1" organization="Example Corp" canManage />)
    expect(row(/^Okta/)).toHaveTextContent('Active')
    expect(row(/^Okta/)).toHaveTextContent(WAITING)
  })

  it.each(['approved', 'rejected', 'expired', 'superseded'])(
    'a change %s does not wait',
    (status) => {
      state.pending = [change({ status })]
      render(<IdentityProvidersPanel tenantId="o1" organization="Example Corp" canManage />)
      expect(row(/^Microsoft Entra ID/)).toHaveTextContent('Not set up')
    }
  )

  it('offers the link to the page where an owner decides', async () => {
    state.pending = [change({})]
    const user = userEvent.setup()
    render(<PendingSSOChangesNotice tenantId="o1" appUrl="https://app.example.com/" />)
    await user.click(screen.getByRole('button', { name: 'Copy approval link' }))
    expect(copy).toHaveBeenCalledWith('https://app.example.com/settings/sign-in?tab=sso-approvals')
    expect(await screen.findByRole('button', { name: 'Copied' })).toBeInTheDocument()
  })

  it.each([undefined, 'javascript:alert(1)'])('offers no link for the address %s', (appUrl) => {
    state.pending = [change({})]
    render(<PendingSSOChangesNotice tenantId="o1" appUrl={appUrl} />)
    expect(screen.queryByRole('button', { name: 'Copy approval link' })).not.toBeInTheDocument()
  })
})

describe('a change that was closed with its connection', () => {
  it.each([
    ['connection_turned_off', /Closed because the connection was turned off/],
    ['connection_removed', /Closed because the connection was removed/],
  ])('tells whoever proposed it why (%s)', (closed_reason, text) => {
    state.closed = [change({ status: 'superseded', closed_reason })]
    render(<PendingSSOChangesNotice tenantId="o1" appUrl="https://app.example.com/" />)
    expect(screen.getByText(/add the Microsoft Entra ID/)).toBeInTheDocument()
    expect(screen.getByText(text)).toBeInTheDocument()
    expect(screen.queryByText(WAITING)).not.toBeInTheDocument()
    expect(screen.queryByRole('button', { name: 'Copy approval link' })).not.toBeInTheDocument()
  })
})

describe('what a change does', () => {
  const full = change({
    summary: 'the server text',
    payload: {
      provider: 'entra_id',
      display_name: 'Corp',
      client_id: 'cid-1',
      auto_provision: true,
    },
  })

  it.each([
    ['waiting', () => (state.pending = [full])],
    ['closed', () => (state.closed = [{ ...full, status: 'superseded' }])],
  ])('is worded by the console while it is %s', (_state, set) => {
    set()
    render(<PendingSSOChangesNotice tenantId="o1" appUrl="https://app.example.com/" />)
    expect(
      screen.getByText(/Add the Microsoft Entra ID identity provider "Corp" \(client ID "cid-1"/)
    ).toBeInTheDocument()
    expect(screen.queryByText(/the server text/)).not.toBeInTheDocument()
  })
})

describe('whether a provider is on', () => {
  const okta = { id: 'p1', provider: 'okta', is_active: true, display_name: 'Corp', client_id: 'y' }
  const save = async (user: ReturnType<typeof userEvent.setup>) => {
    await user.click(screen.getByRole('button', { name: /^(Save|Update)/ }))
    await waitFor(() => expect(state.update).toHaveBeenCalled())
    return state.update.mock.calls[0][2] as Record<string, unknown>
  }
  const open = async () => {
    state.providers = [okta]
    const user = userEvent.setup()
    const view = render(
      <IdentityProvidersPanel tenantId="o1" organization="Example Corp" canManage />
    )
    await user.click(row(/^Okta/))
    await user.type(screen.getByDisplayValue('Corp'), ' SSO')
    return { user, ...view }
  }

  it('is not sent with another change, also when it was turned off meanwhile', async () => {
    const { user, rerender } = await open()
    state.providers = [{ ...okta, is_active: false }]
    rerender(<IdentityProvidersPanel tenantId="o1" organization="Example Corp" canManage />)
    const sent = await save(user)
    expect(sent.display_name).toBe('Corp SSO')
    expect(sent.is_active).toBeUndefined()
  })

  it('is sent when the switch was changed', async () => {
    const { user } = await open()
    await user.click(screen.getByRole('switch', { name: 'Status' }))
    expect((await save(user)).is_active).toBe(false)
  })

  it('is not sent when the switch was changed back', async () => {
    const { user } = await open()
    await user.click(screen.getByRole('switch', { name: 'Status' }))
    await user.click(screen.getByRole('switch', { name: 'Status' }))
    expect((await save(user)).is_active).toBeUndefined()
  })
})
