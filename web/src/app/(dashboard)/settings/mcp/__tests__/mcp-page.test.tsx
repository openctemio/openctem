import { describe, it, expect, vi, beforeEach } from 'vitest'
import { render, screen, within } from '@testing-library/react'
import userEvent from '@testing-library/user-event'
import MCPSettingsPage from '../page'

const mockCreate = vi.fn()
const mockOrgConnections = vi.fn((_on: boolean) => ({ data: undefined, isLoading: false }))
let perms = new Set<string>()
let role = 'member'
const ADMIN_AI = ['ai:settings:read', 'ai:connections:manage']
let mcpEnabled = true
const setParams = (search: string) =>
  window.history.replaceState(null, '', `/settings/mcp${search}`)
const setTabParam = (tab: string | null) => setParams(tab ? `?tab=${tab}` : '')

vi.mock('@/features/api-keys/api/use-api-keys', () => ({
  useCreateApiKey: () => ({ trigger: mockCreate, isMutating: false }),
  useApiKeyPolicy: () => ({
    data: { max_lifetime_days: 90, default_max_lifetime_days: 90, ceiling_days: 365 },
  }),
}))
vi.mock('sonner', () => ({ toast: { success: vi.fn(), error: vi.fn() } }))
vi.mock('@/lib/clipboard', () => ({ copyToClipboard: vi.fn(async () => true) }))
vi.mock('@/lib/permissions', () => ({
  Permission: {
    ApiKeysWrite: 'integrations:api_keys:write',
    AISettingsRead: 'ai:settings:read',
    AIConnectionsManage: 'ai:connections:manage',
  },
  useHasPermission: (p: string) => perms.has(p),
  useCanMutate: () => perms.has('settings:write'),
}))
const loadTenants = () => {}
vi.mock('@/context/tenant-provider', () => ({
  useTenant: () => ({
    currentTenant: { id: 't1', name: 'Acme', slug: 'acme', role },
    tenants: [],
    loadTenants,
  }),
}))
// The cards have their own tests (features/mcp-oauth).
vi.mock('@/features/mcp-oauth/components/mcp-policy-card', () => ({
  McpPolicyCard: () => <div>policy card</div>,
}))
vi.mock('@/features/mcp-oauth/components/finding-details-card', () => ({
  FindingDetailsCard: () => <div>details card</div>,
}))
vi.mock('@/features/mcp-oauth/components/approved-publishers-card', () => ({
  ApprovedPublishersCard: () => null,
}))
vi.mock('@/features/mcp-oauth/components/unverified-apps-card', () => ({
  UnverifiedAppsCard: () => null,
}))
vi.mock('@/features/mcp-oauth/components/org-clients-card', () => ({ OrgClientsCard: () => null }))
vi.mock('@/features/mcp-oauth/components/mcp-status-strip', () => ({
  McpStatusStrip: () => <div>status strip</div>,
}))
vi.mock('@/features/mcp-oauth/api/access-requests', () => ({
  useAccessRequests: (on: boolean) => ({
    data: on ? { data: [{ id: 'r1' }, { id: 'r2' }] } : undefined,
  }),
}))
vi.mock('@/features/mcp-oauth/components/access-requests-card', () => ({
  AccessRequestsCard: () => <div>requests card</div>,
}))
vi.mock('@/features/mcp-oauth/api/connections', () => ({
  useMcpPolicy: (on: boolean) => ({
    data: on ? { any_client: false, enabled: mcpEnabled } : undefined,
  }),
  useMcpStatus: (on: boolean) => ({ data: on ? { enabled: mcpEnabled } : undefined }),
  useMyReach: () => ({ data: undefined }),
  useOrgClients: () => ({ data: undefined, isLoading: false }),
  useOrgConnections: (on: boolean) => mockOrgConnections(on),
  useMyConnections: () => ({ data: undefined, isLoading: false }),
  setAskFirst: vi.fn(),
  fetchMyConnections: vi.fn(async () => ({ data: [] })),
  revokeOrgConnection: vi.fn(),
  scopeOrgConnection: vi.fn(),
  stopOrgDetails: vi.fn(),
}))

describe('Outside AI apps (MCP) settings page', () => {
  beforeEach(() => {
    vi.clearAllMocks()
    perms = new Set(['integrations:api_keys:write'])
    role = 'member'
    mcpEnabled = true
    setTabParam(null)
  })

  // UX-196: while MCP is Off, the key dialog and the connection test say the
  // server refuses every request, instead of reading as ready to use.
  it('says a key and a test are refused while MCP is turned off', async () => {
    role = 'owner'
    perms = new Set(['integrations:api_keys:write', ...ADMIN_AI])
    mcpEnabled = false
    const fetchMock = vi.fn(async () => ({
      ok: true,
      json: async () => ({ device_authorization_endpoint: '/device' }),
    }))
    vi.stubGlobal('fetch', fetchMock)
    setParams('?way=app')
    const { unmount } = render(<MCPSettingsPage />)
    await userEvent.click(screen.getByRole('button', { name: 'Check' }))
    await userEvent.click(screen.getByRole('button', { name: /test connection/i }))
    expect(
      await screen.findByText(/The MCP server is turned off for this organization/)
    ).toBeInTheDocument()
    unmount()
    setParams('?way=job')
    render(<MCPSettingsPage />)
    await userEvent.click(screen.getByRole('button', { name: 'Generate key' }))
    expect(screen.getByTestId('mcp-key-off')).toHaveTextContent(/refuses this key/)
    vi.unstubAllGlobals()
  })

  it('makes a key only where a job is connected, not from the header', () => {
    role = 'owner'
    perms = new Set(['integrations:api_keys:write', ...ADMIN_AI])
    render(<MCPSettingsPage />)
    expect(screen.queryByRole('button', { name: 'Generate key' })).toBeNull()
  })

  it('says nothing of the kind while MCP is on', async () => {
    role = 'owner'
    perms = new Set(['integrations:api_keys:write', ...ADMIN_AI])
    setParams('?way=job')
    render(<MCPSettingsPage />)
    await userEvent.click(screen.getByRole('button', { name: 'Generate key' }))
    expect(screen.queryByTestId('mcp-key-off')).not.toBeInTheDocument()
  })

  it('shows a member only how to connect, with a link to their connections', () => {
    render(<MCPSettingsPage />)
    expect(screen.getByText('Outside AI apps (MCP)')).toBeInTheDocument()
    // No page tabs for a member, only how to connect.
    expect(screen.queryByRole('tab', { name: 'Policy' })).toBeNull()
    expect(screen.queryByRole('tab', { name: 'Connect' })).toBeNull()
    expect(
      screen.getByRole('combobox', { name: 'What do you want to connect?' })
    ).toBeInTheDocument()
    expect(screen.queryByText('status strip')).toBeNull()
    expect(
      screen.getByRole('link', { name: /See and disconnect your connected applications/ })
    ).toHaveAttribute('href', '/settings/me/connected-apps')
  })

  it('tells a member before the steps that connecting does not work now', () => {
    mcpEnabled = false
    render(<MCPSettingsPage />)
    const notice = screen.getByText('MCP is turned off for this organization')
    expect(screen.getByText(/Ask an owner of the organization/)).toBeInTheDocument()
    expect(screen.queryByRole('button', { name: 'Turn on in Policy' })).toBeNull()
    const steps = screen.getByRole('combobox', { name: 'What do you want to connect?' })
    expect(notice.compareDocumentPosition(steps)).toBe(Node.DOCUMENT_POSITION_FOLLOWING)
  })

  it('says nothing to a member while MCP is on', () => {
    render(<MCPSettingsPage />)
    expect(screen.queryByText('MCP is turned off for this organization')).toBeNull()
  })

  it('gives administrators the tabs, the waiting count and the tab from the URL', () => {
    perms = new Set(['integrations:api_keys:write', ...ADMIN_AI, 'settings:write'])
    role = 'owner'
    setTabParam('policy')
    render(<MCPSettingsPage />)
    const tabs = screen.getAllByRole('tab').map((t) => t.textContent)
    expect(tabs).toEqual(['Connect', 'Applications2', 'Connections', 'Policy'])
    expect(screen.getByText('status strip')).toBeInTheDocument()
    expect(screen.getByText('policy card')).toBeInTheDocument()
  })

  it('renders the clicked tab on the first click and keeps the URL in step', async () => {
    perms = new Set(['integrations:api_keys:write', ...ADMIN_AI, 'settings:write'])
    role = 'owner'
    render(<MCPSettingsPage />)
    expect(screen.queryByText('policy card')).toBeNull()
    expect(screen.queryByText('details card')).toBeNull()
    await userEvent.click(screen.getByRole('tab', { name: 'Policy' }))
    expect(screen.getByText('policy card')).toBeInTheDocument()
    expect(screen.getByText('details card')).toBeInTheDocument()
    expect(window.location.search).toBe('?tab=policy')
    await userEvent.click(screen.getByRole('tab', { name: 'Connect' }))
    expect(screen.queryByText('policy card')).toBeNull()
    expect(window.location.search).toBe('')
  })

  // API docs: specs/ai-rights.md, R1 and R4
  it.each([
    ['ai:settings:read', ['Connect', 'Applications', 'Policy']],
    ['ai:connections:manage', ['Connect', 'Connections']],
  ])('shows a member with %s only its tabs', (permission, tabs) => {
    perms = new Set([permission])
    render(<MCPSettingsPage />)
    expect(screen.getAllByRole('tab').map((t) => t.textContent)).toEqual(tabs)
  })

  it('reads the connections of everyone only when their tab is open', async () => {
    role = 'owner'
    perms = new Set(['settings:read', ...ADMIN_AI])
    render(<MCPSettingsPage />)
    expect(mockOrgConnections).not.toHaveBeenCalledWith(true)
    await userEvent.click(screen.getByRole('tab', { name: 'Connections' }))
    expect(mockOrgConnections).toHaveBeenLastCalledWith(true)
  })

  it('ignores a tab the caller may not see', () => {
    setTabParam('connections')
    render(<MCPSettingsPage />)
    expect(mockOrgConnections).not.toHaveBeenCalledWith(true)
    expect(screen.queryByText('No connected applications')).toBeNull()
  })

  it('generates a key with exactly the MCP read scopes and reveals it once', async () => {
    mockCreate.mockResolvedValueOnce({ key: 'oct_secret_generated', key_prefix: 'oct_secr' })
    setParams('?way=job')
    render(<MCPSettingsPage />)
    await userEvent.click(screen.getByRole('button', { name: 'Generate key' }))
    await userEvent.click(
      within(screen.getByRole('dialog')).getByRole('button', { name: 'Generate key' })
    )
    expect(mockCreate).toHaveBeenCalledWith(
      expect.objectContaining({
        scopes: ['findings:read', 'assets:read', 'compliance:frameworks:read'],
        // Every key expires: the API requires 1 to 365 days.
        expires_in_days: 90,
      })
    )
    expect(await screen.findByText('oct_secret_generated')).toBeInTheDocument()
  })
})
