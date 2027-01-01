import { beforeEach, describe, expect, it, vi } from 'vitest'
import { fireEvent, render, screen } from '@testing-library/react'

const state = vi.hoisted(() => ({
  group: null as unknown,
  error: null as unknown,
  assets: [] as unknown[],
  breakdown: undefined as unknown,
  breakdownError: undefined as unknown,
  retryBreakdown: vi.fn(),
  refresh: vi.fn(),
}))

vi.mock('next/navigation', () => ({
  useRouter: () => ({ push: vi.fn(), replace: vi.fn() }),
  usePathname: () => '/assets/groups/g1',
}))
vi.mock('@/components/layout', () => ({
  Main: ({ children }: { children: React.ReactNode }) => <main>{children}</main>,
  useBreadcrumbTitle: () => {},
}))
vi.mock('@/context/tenant-provider', () => ({
  useTenant: () => ({ currentTenant: { id: 't1' }, isLoading: false }),
}))
vi.mock('@/lib/permissions', async (orig) => ({
  ...(await orig<typeof import('@/lib/permissions')>()),
  usePermissions: () => ({ can: () => true }),
}))
vi.mock('@/features/asset-types/api/use-asset-type-registry', () => ({
  useAssetTypeRegistry: () => ({ registry: undefined }),
}))
vi.mock('@/features/asset-groups/api', () => ({
  useGroupBreakdownApi: () => ({
    data: state.breakdown,
    error: state.breakdownError,
    mutate: state.retryBreakdown,
  }),
}))
vi.mock('@/features/asset-groups', () => ({
  EditGroupDialog: () => null,
  AddAssetsDialog: () => null,
  useAssetGroup: () => ({
    data: state.group,
    isLoading: false,
    error: state.error,
    mutate: state.refresh,
  }),
  useGroupAssets: () => ({
    data: state.assets,
    total: state.assets.length,
    isLoading: false,
    mutate: vi.fn(),
  }),
  useGroupFindings: () => ({ data: [], total: 0, isLoading: false }),
  useUpdateAssetGroup: () => ({ trigger: vi.fn(), isMutating: false }),
  useDeleteAssetGroup: () => ({ trigger: vi.fn(), isMutating: false }),
  useRemoveAssetsFromGroup: () => ({ trigger: vi.fn(), isMutating: false }),
  useAddAssetsToGroup: () => ({ trigger: vi.fn(), isMutating: false }),
}))

import AssetGroupDetailPage from '../[id]/page'

const group = {
  id: 'g1',
  name: 'Core',
  description: '',
  environment: 'production',
  criticality: 'high',
  assetCount: 340,
  findingCount: 0,
  riskScore: 10,
  createdAt: '2026-01-01T00:00:00Z',
  updatedAt: '2026-01-02T00:00:00Z',
  tags: [],
}

function renderPage() {
  // A settled thenable, so `use(params)` reads it without suspending.
  const value = { id: 'g1' }
  const params = Object.assign(Promise.resolve(value), { status: 'fulfilled', value })
  render(<AssetGroupDetailPage params={params} />)
}

beforeEach(() => {
  state.group = null
  state.error = null
  state.assets = []
  state.breakdown = undefined
  state.breakdownError = undefined
  state.retryBreakdown.mockReset()
  window.history.replaceState(null, '', '/assets/groups/g1')
  state.refresh.mockReset()
})

describe('/assets/groups/[id]', () => {
  it('a server error offers retry and is not "Group not found"', async () => {
    state.error = Object.assign(new Error('boom'), { statusCode: 500 })
    renderPage()
    fireEvent.click(await screen.findByRole('button', { name: /retry/i }))
    expect(state.refresh).toHaveBeenCalled()
    expect(screen.queryByText('Group not found')).toBeNull()
  })

  it('a 404 reads as not found', async () => {
    state.error = Object.assign(new Error('nope'), { statusCode: 404 })
    renderPage()
    expect(await screen.findByText('Group not found')).toBeInTheDocument()
  })

  it('a group larger than the loaded page says its figures are partial', async () => {
    state.group = group
    state.assets = Array.from({ length: 100 }, (_, i) => ({
      id: `a${i}`,
      name: `asset ${i}`,
      type: 'host',
      status: 'active',
      riskScore: 1,
      findingCount: 0,
      lastSeen: '2026-01-01T00:00:00Z',
    }))
    window.history.replaceState(null, '', '/assets/groups/g1?tab=assets')
    renderPage()
    expect(await screen.findAllByText(/Based on the first 100 of 340/)).not.toHaveLength(0)
  })

  it('the breakdowns count every member, not the loaded page', async () => {
    state.group = { ...group, assetCount: 150, findingCount: 1 }
    // The loaded page holds hosts only; the domain with the critical finding is
    // member number 140.
    state.assets = Array.from({ length: 100 }, (_, i) => ({
      id: `a${i}`,
      name: `asset ${i}`,
      type: 'host',
      status: 'active',
      riskScore: 1,
      findingCount: 0,
      lastSeen: '2026-01-01T00:00:00Z',
    }))
    state.breakdown = {
      assets_by_type: { host: 149, domain: 1 },
      findings_by_severity: { critical: 1 },
    }
    renderPage()
    expect(await screen.findByText('149')).toBeInTheDocument()
    expect(
      screen.getByRole('link', { name: 'Open 1 critical findings of this group' })
    ).toBeInTheDocument()
    expect(screen.queryByText(/Based on the first/)).toBeNull()
  })

  const noAssets = 'No assets in this group yet'
  const severityLink = /findings of this group$/

  it('breakdowns still loading state no count', async () => {
    state.group = group
    renderPage()
    expect(await screen.findByText('Assets by type')).toBeInTheDocument()
    expect(screen.queryByText(noAssets)).toBeNull()
    expect(screen.queryByRole('link', { name: severityLink })).toBeNull()
    expect(screen.getAllByRole('status')).toHaveLength(2)
  })

  it('breakdowns that failed to load say so and offer retry, never zero', async () => {
    state.group = group
    state.breakdownError = Object.assign(new Error('boom'), { statusCode: 500 })
    renderPage()
    const retries = await screen.findAllByRole('button', { name: /retry/i })
    expect(retries).toHaveLength(2)
    expect(screen.queryByText(noAssets)).toBeNull()
    expect(screen.queryByRole('link', { name: severityLink })).toBeNull()
    fireEvent.click(retries[0])
    expect(state.retryBreakdown).toHaveBeenCalled()
  })

  it('a group counted as empty says it is empty', async () => {
    state.group = { ...group, assetCount: 0 }
    state.breakdown = { assets_by_type: {}, findings_by_severity: {} }
    renderPage()
    expect(await screen.findByText(noAssets)).toBeInTheDocument()
    expect(
      screen.getByRole('link', { name: 'Open 0 critical findings of this group' })
    ).toBeInTheDocument()
    expect(screen.queryByRole('status')).toBeNull()
  })
})
