/**
 * Each organization has its own address (study 889): the connect page gives it
 * to a person in several organizations under a name of its own, and the consent
 * page of such an address cannot change the organization.
 */
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest'
import { fireEvent, render, screen, waitFor } from '@testing-library/react'

import { I18nProvider } from '@/context/i18n-provider'

import { ConnectPanel } from '../components/connect-panel'
import { ConnectionTest } from '../components/connection-test'
import { ConsentView } from '../components/consent-view'
import { DeviceCodeView } from '../components/device-code-view'
import { buildSetup } from '../lib/client-setup'
import { connectionName } from '../lib/connection-name'

Element.prototype.scrollIntoView = vi.fn()

const REQUEST_ID = '0199b6a0-1c2d-7e3f-8a9b-0c1d2e3f4a5b'
const PAY = '7d1f3a52-0c4e-4b9a-9e63-2f8b5c6d1a07'
const SHOP = '0199b6a0-0000-7000-8000-000000000001'

const shop = { id: SHOP, slug: 'nova-shop', name: 'Nova Shop', role: 'member' }
const pay = { id: PAY, slug: 'nova-pay', name: 'Nova Pay', role: 'member' }
const tenant = {
  currentTenant: shop,
  tenants: [shop, pay],
  loadTenants: vi.fn(),
  switchTeam: vi.fn(),
  isSwitching: false,
}
vi.mock('@/context/tenant-provider', () => ({ useTenant: () => tenant }))
const push = vi.fn()
vi.mock('next/navigation', () => ({ useRouter: () => ({ push }) }))
vi.mock('@/features/ai-access/api/use-ai-access', () => ({
  useOwnAccess: () => ({ data: { role: 'use', can_change: false }, mutate: vi.fn() }),
  useChangeAccess: () => vi.fn(),
}))
vi.mock('@/hooks/use-my-user-id', () => ({ useMyUserId: () => 'me' }))
vi.mock('../api/connections', () => ({
  useOrgClients: () => ({ data: undefined, isLoading: false }),
  useMyReach: () => ({ data: undefined }),
  createOrgClient: vi.fn(),
  fetchMyConnections: async () => ({ data: [] }),
}))
vi.mock('@/features/api-keys/api/use-api-keys', () => ({
  useCreateApiKey: () => ({ trigger: vi.fn(), isMutating: false }),
  useApiKeyPolicy: () => ({ data: { max_lifetime_days: 90 } }),
}))

const fetchFn = vi.fn()

beforeEach(() => {
  push.mockReset()
  fetchFn.mockReset()
  vi.stubGlobal('fetch', fetchFn)
  window.history.replaceState(null, '', '/settings/mcp')
})
afterEach(() => vi.unstubAllGlobals())

const en = (node: React.ReactNode) => render(<I18nProvider locale="en">{node}</I18nProvider>)
const text = () => document.body.textContent ?? ''

describe('the name of a connection', () => {
  const org = (id: string, slug: string) => ({ id, slug })

  it('stays openctem for a person in one organization', () => {
    expect(connectionName(org('1', 'nova-pay'), [org('1', 'nova-pay')])).toBe('openctem')
  })

  it('carries the short name of the organization, without accents', () => {
    const all = [org('1', 'Công-ty-Đông-Á'), org('2', 'b')]
    expect(connectionName(all[0], all)).toBe('openctem-cong-ty-dong-a')
  })

  it('cuts the short name to 20 characters and numbers a repeat', () => {
    const all = [
      org('2', 'international-payments-europe'),
      org('1', 'international-payments-asia'),
      org('3', 'international-paymen-2'),
    ]
    const names = all.map((o) => connectionName(o, all))
    expect(names).toEqual([
      'openctem-international-paymen-2',
      'openctem-international-paymen',
      'openctem-international-paymen-3',
    ])
  })
})

describe('the commands', () => {
  const url = 'https://ctem.example/api/v1/mcp'

  it('name the connection of the organization and leave the plugin names', () => {
    const all = buildSetup(`${url}/o/${PAY}`, undefined, 'openctem-nova-pay')
    expect(all['claude-code'].connect).toContain('--scope user openctem-nova-pay ')
    expect(all['claude-code'].connect).toContain('claude mcp login openctem-nova-pay')
    expect(all.codex.connect).toContain('codex mcp add openctem-nova-pay --url ')
    expect(all.cursor.config).toContain('"openctem-nova-pay"')
    expect(all.vscode.config).toContain('"openctem-nova-pay"')
    expect(all.gemini.config).toContain('"openctem-nova-pay"')
    expect(all.kiro.connect).toContain('--name openctem-nova-pay ')
    expect(all['claude-code'].removeConnection).toContain('remove --scope user openctem-nova-pay')
    expect(all['claude-code'].skills).toContain('claude plugin install openctem@openctem')
    const connections = Object.values(all)
      .flatMap((c) => [c.connect, c.config, c.removeConnection, c.removeEntry])
      .join('\n')
    expect(connections).not.toMatch(/openctem(?![-\w@.])/)
  })
})

describe('the connect page', () => {
  const props = {
    orgName: 'Nova Shop',
    canWriteKeys: false,
    canReadClients: false,
    canRegister: false,
    canJoin: false,
    status: { enabled: true, api_keys_allowed: true, device_flow_allowed: true },
  }

  it('gives a person in several organizations the address of the chosen one', () => {
    en(<ConnectPanel {...props} organizations={[shop, pay]} currentOrgId={SHOP} />)
    expect(text()).toContain(`/api/v1/mcp/o/${SHOP}`)
    expect(screen.getByText(/Each organization is its own connection/)).toBeVisible()
    fireEvent.click(screen.getByRole('button', { name: 'Organization' }))
    fireEvent.click(screen.getByRole('option', { name: /Nova Pay/ }))
    expect(text()).toContain(`/api/v1/mcp/o/${PAY}`)
    expect(text()).not.toContain(SHOP)
    expect(text()).toContain('claude mcp login openctem-nova-pay')
    expect(text()).toContain('The page that opens must say Nova Pay.')
    expect(tenant.switchTeam).not.toHaveBeenCalled()
  })

  it.each([
    ['paste', 'claude mcp login openctem-nova-pay --no-browser'],
    ['ssh', 'claude mcp remove --scope user openctem-nova-pay'],
    ['there', 'claude mcp login openctem-nova-pay'],
    ['code', '"openctem-nova-pay"'],
  ])('gives the same address and name on another machine (%s)', (signin, command) => {
    window.history.replaceState(null, '', `/settings/mcp?machine=other&signin=${signin}`)
    en(<ConnectPanel {...props} organizations={[shop, pay]} currentOrgId={SHOP} />)
    fireEvent.click(screen.getByRole('button', { name: 'Organization' }))
    fireEvent.click(screen.getByRole('option', { name: /Nova Pay/ }))
    expect(text()).toContain(command)
    expect(text()).toContain(`/api/v1/mcp/o/${PAY}`)
    expect(text()).not.toContain(SHOP)
    expect(text()).not.toMatch(/(login|user|auth) openctem(?!-)/)
    const parts = text().split('The page that opens must say Nova Pay.')
    expect(parts).toHaveLength(2)
    // Said before the person is told to press Allow.
    expect(parts[0]).not.toContain('claude mcp')
  })

  it('keeps the shared address for a person in one organization', () => {
    en(<ConnectPanel {...props} organizations={[shop]} currentOrgId={SHOP} />)
    expect(text()).toContain('/api/v1/mcp')
    expect(text()).not.toContain('/api/v1/mcp/o/')
    expect(text()).toContain('claude mcp login openctem')
    expect(screen.queryByRole('button', { name: 'Organization' })).toBeNull()
  })

  it('tests the address it shows', async () => {
    fetchFn.mockResolvedValue(new Response('{}'))
    en(<ConnectionTest endpoint={`https://ctem.example/api/v1/mcp/o/${PAY}`} />)
    fireEvent.click(screen.getByRole('button', { name: 'Test connection' }))
    await waitFor(() =>
      expect(fetchFn.mock.calls.map((c) => String(c[0]))).toContain(
        `/.well-known/oauth-protected-resource/api/v1/mcp/o/${PAY}`
      )
    )
  })
})

const consent = {
  id: REQUEST_ID,
  client_name: 'Claude',
  client_id: 'https://claude.ai/oauth/client.json',
  client_kind: 'metadata_document',
  client_host: 'claude.ai',
  redirect_host: 'claude.ai',
  redirect_uri: 'https://claude.ai/api/mcp/auth_callback',
  loopback_only: false,
  verified: true,
  scopes: [{ scope: 'mcp:read', title: 'Read', write: false, granted: true, not_allowed: false }],
  expires_at: '2099-01-01T00:00:00Z',
}

describe('consent for the address of one organization', () => {
  it('shows the organization and offers no other', async () => {
    fetchFn.mockImplementation(
      async () => new Response(JSON.stringify({ ...consent, organization_fixed: true }))
    )
    en(<ConsentView requestId={REQUEST_ID} />)
    expect(
      await screen.findByText('The address you gave Claude belongs to this organization.')
    ).toBeVisible()
    expect(screen.getByText('Nova Shop')).toBeVisible()
    expect(screen.queryByRole('button', { name: 'Organization' })).toBeNull()
  })

  it('says in the language of the person that the organization cannot be opened', async () => {
    fetchFn.mockImplementation(
      async () =>
        new Response(JSON.stringify({ code: 'organization_mismatch', message: 'server text' }), {
          status: 409,
        })
    )
    en(<ConsentView requestId={REQUEST_ID} />)
    expect(
      await screen.findByText(/You cannot open the organization of this address/)
    ).toBeVisible()
    expect(screen.queryByText('server text')).toBeNull()
  })
})

describe('a code of an address of one organization', () => {
  it('opens the consent page in that organization', async () => {
    fetchFn.mockImplementation(
      async () => new Response(JSON.stringify({ request_id: REQUEST_ID, org: PAY }))
    )
    en(<DeviceCodeView />)
    fireEvent.change(screen.getByLabelText('Code'), { target: { value: 'BCDFGHJK' } })
    fireEvent.click(screen.getByRole('button', { name: 'Continue' }))
    await waitFor(() =>
      expect(push).toHaveBeenCalledWith(`/oauth/consent?request=${REQUEST_ID}&org=${PAY}`)
    )
  })
})
