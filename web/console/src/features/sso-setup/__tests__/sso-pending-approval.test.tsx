import { beforeEach, describe, expect, it, vi } from 'vitest'
import { render, screen } from '@testing-library/react'
import userEvent from '@testing-library/user-event'

const state = vi.hoisted(() => ({
  providers: [] as Record<string, unknown>[],
  pending: [] as Record<string, unknown>[],
}))
const copy = vi.hoisted(() => vi.fn().mockResolvedValue(true))

vi.mock('@/lib/clipboard', () => ({ copyToClipboard: copy }))
vi.mock('@console/features/saml/api/use-saml-config', () => ({
  usePendingSSOChanges: () => ({ data: { changes: state.pending }, mutate: vi.fn() }),
}))
vi.mock('@console/features/sso/api/use-org-identity-providers', () => ({
  useOrgIdentityProviders: () => ({
    data: state.providers,
    appUrl: 'https://app.example.com',
    mutate: vi.fn(),
  }),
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
    render(<IdentityProvidersPanel tenantId="o1" canManage />)
    expect(row(/^Okta/)).toHaveTextContent('Needs client secret')
    expect(row(/^Okta/)).not.toHaveTextContent('Active')
    await userEvent.click(row(/^Okta/))
    expect(screen.getByRole('alert')).toHaveTextContent('Enter the client secret again and save.')
    expect(screen.getByPlaceholderText('Leave empty to keep current')).toHaveAccessibleDescription(
      /cannot be read/
    )
  })

  it('says so to an administrator who cannot change it', async () => {
    render(<IdentityProvidersPanel tenantId="o1" canManage={false} />)
    await userEvent.click(row(/^Okta/))
    expect(screen.getByText('Stored, but cannot be read')).toBeInTheDocument()
  })
})

describe("a provider that waits for an owner's approval", () => {
  it('says so, never "Not set up"', () => {
    state.pending = [change({})]
    render(<IdentityProvidersPanel tenantId="o1" canManage />)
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
    render(<IdentityProvidersPanel tenantId="o1" canManage />)
    expect(row(/^Okta/)).toHaveTextContent('Active')
    expect(row(/^Okta/)).toHaveTextContent(WAITING)
  })

  it.each(['approved', 'rejected', 'expired', 'superseded'])(
    'a change %s does not wait',
    (status) => {
      state.pending = [change({ status })]
      render(<IdentityProvidersPanel tenantId="o1" canManage />)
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
