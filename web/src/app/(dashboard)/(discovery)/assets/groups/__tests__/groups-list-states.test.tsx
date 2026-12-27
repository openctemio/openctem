import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest'
import { act, fireEvent, render, screen, waitFor } from '@testing-library/react'

const state = vi.hoisted(() => ({
  isError: false,
  data: [] as unknown[],
  truncated: false,
  total: 0,
  refresh: vi.fn(),
  filters: undefined as unknown,
  bulkDelete: vi.fn(),
  search: '',
  can: true,
  findingsAsOf: undefined as string | undefined,
  neverScanned: {} as Record<string, number>,
}))

vi.mock('next/navigation', () => ({
  useRouter: () => ({ push: vi.fn(), replace: vi.fn() }),
  usePathname: () => '/assets/groups',
}))
vi.mock('@/context/tenant-provider', () => ({
  useTenant: () => ({ currentTenant: { id: 't1' }, isLoading: false }),
}))
vi.mock('@/lib/permissions', async (orig) => ({
  ...(await orig<typeof import('@/lib/permissions')>()),
  usePermissions: () => ({ can: () => state.can }),
}))
vi.mock('@/components/layout', () => ({
  Main: ({ children }: { children: React.ReactNode }) => <main>{children}</main>,
}))
vi.mock('@/features/assets/components/assets-section-tabs', () => ({
  AssetsSectionTabs: () => null,
}))
vi.mock('@/hooks/use-url-param', () => ({
  useUrlFilter: (key: string, fallback: string) => [
    key === 'q' ? state.search : fallback,
    (v: string) => {
      if (key === 'q') state.search = v
    },
  ],
  useUrlFilterList: () => [[], vi.fn()],
}))
vi.mock('@/features/assets', () => ({
  useAssets: () => ({ assets: [], total: 0, isLoading: false }),
}))
vi.mock('@/features/asset-groups', () => ({
  CreateGroupDialog: () => null,
  EditGroupDialog: () => null,
  GroupQuickView: () => null,
  useAllAssetGroups: (opts: { filters: unknown }) => {
    state.filters = opts.filters
    return {
      data: state.data,
      total: state.total,
      truncated: state.truncated,
      cap: 1000,
      isLoading: false,
      isError: state.isError,
      error: state.isError ? Object.assign(new Error('boom'), { statusCode: 500 }) : null,
      mutate: state.refresh,
    }
  },
  useGroupAssets: () => ({ data: [] }),
  useAssetGroupStats: () => ({
    data: {
      total: 3,
      byCriticality: {},
      totalAssets: 0,
      averageRiskScore: 0,
      findingsAsOf: state.findingsAsOf,
    },
    isLoading: false,
  }),
  useCreateAssetGroup: () => ({ trigger: vi.fn() }),
  useUpdateAssetGroup: () => ({ trigger: vi.fn() }),
  useDeleteAssetGroup: () => ({ trigger: vi.fn() }),
  useAddAssetsToGroup: () => ({ trigger: vi.fn(), isMutating: false }),
  useBulkAssetGroupOperations: () => ({ bulkDelete: state.bulkDelete, bulkUpdate: vi.fn() }),
}))

// Only the count of never scanned assets is asked for here.
vi.mock('@/lib/api/client', async (orig) => ({
  ...(await orig<typeof import('@/lib/api/client')>()),
  get: async () => ({ counts: state.neverScanned }),
}))

import { SWRConfig } from 'swr'
import { I18nProvider } from '@/context/i18n-provider'
import AssetGroupsPage from '../page'

beforeEach(() => {
  state.isError = false
  state.data = []
  state.truncated = false
  state.total = 0
  state.search = ''
  state.can = true
  state.findingsAsOf = undefined
  state.refresh.mockReset()
  state.bulkDelete.mockReset()
})

const group = (id: string, name: string) => ({
  id,
  name,
  environment: 'production',
  criticality: 'high',
  assetCount: 0,
  findingCount: 0,
  riskScore: 0,
})

describe('/assets/groups', () => {
  it('says how old the finding counts are, only when they lag, and moves nothing for it', () => {
    state.data = [group('g1', 'Payments')]
    const header = () => screen.getByRole('button', { name: 'Findings' })
    const { rerender, container } = render(<AssetGroupsPage />)
    expect(header()).toHaveAttribute('title', 'Findings')
    expect(header()).not.toHaveAttribute('aria-description')
    const text = container.textContent

    state.findingsAsOf = new Date(Date.now() - 10 * 60_000).toISOString()
    rerender(<AssetGroupsPage />)
    expect(header()).toHaveAttribute('title', 'Findings. Counted 10 minutes ago')
    expect(header()).toHaveAttribute('aria-description', 'Counted 10 minutes ago')
    // No line of its own above the table.
    expect(container.textContent).toBe(text)
  })

  it('a failed load shows an error with retry, not the empty state', () => {
    state.isError = true
    render(<AssetGroupsPage />)
    expect(screen.queryByText('No asset groups found')).toBeNull()
    fireEvent.click(screen.getByRole('button', { name: /retry/i }))
    expect(state.refresh).toHaveBeenCalled()
  })

  it('sends the search to the server after a pause', async () => {
    vi.useFakeTimers()
    const { rerender } = render(<AssetGroupsPage />)
    expect(state.filters).not.toHaveProperty('search')
    state.search = 'payments'
    rerender(<AssetGroupsPage />)
    // Still the old request while the user is typing.
    expect(state.filters).not.toHaveProperty('search')
    await act(async () => {
      vi.advanceTimersByTime(400)
    })
    expect(state.filters).toMatchObject({ search: 'payments' })
    vi.useRealTimers()
  })

  it('says when only the first groups are listed', () => {
    state.truncated = true
    state.total = 1500
    state.data = [
      {
        id: 'g1',
        name: 'one',
        environment: 'production',
        criticality: 'high',
        assetCount: 0,
        findingCount: 0,
        riskScore: 0,
      },
    ]
    render(<AssetGroupsPage />)
    expect(screen.getByText(/Showing the first 1,000 of 1,500 groups/)).toBeInTheDocument()
  })

  it('the title row says the list name, its one count and its actions', () => {
    state.data = [group('g1', 'payments')]
    state.total = 1
    render(<AssetGroupsPage />)
    expect(screen.getByRole('heading', { level: 2, name: 'All groups' })).toBeInTheDocument()
    expect(document.querySelectorAll('[data-slot="list-count"]')).toHaveLength(1)
    expect(screen.getByText('1 group')).toBeInTheDocument()
    expect(screen.getByRole('button', { name: 'Refresh' })).toBeInTheDocument()
    expect(screen.getByRole('button', { name: 'Export' })).toBeInTheDocument()
  })

  it('a group name is a link to its page', () => {
    state.data = [group('g 1/x', 'payments')]
    state.total = 1
    render(<AssetGroupsPage />)
    expect(screen.getByRole('link', { name: 'payments' })).toHaveAttribute(
      'href',
      '/assets/groups/g%201%2Fx'
    )
  })

  it('an empty organization sees the first-run state, a narrowed list the no-match state', () => {
    const { unmount } = render(<AssetGroupsPage />)
    expect(screen.getByText('No asset groups yet')).toBeInTheDocument()
    expect(screen.queryByText('No asset groups found')).toBeNull()
    unmount()
    state.search = 'zzz'
    render(<AssetGroupsPage />)
    expect(screen.getByText('No asset groups found')).toBeInTheDocument()
    expect(screen.getByRole('button', { name: 'Clear filters' })).toBeInTheDocument()
  })

  it('has no checkbox column for a user without a bulk permission', () => {
    state.data = [group('g1', 'payments')]
    state.total = 1
    state.can = false
    render(<AssetGroupsPage />)
    expect(screen.queryAllByRole('checkbox')).toHaveLength(0)
    state.can = true
  })

  it('a long name is cut inside its cell, not drawn over the next column', () => {
    state.data = [group('g1', 'a very long group name '.repeat(8))]
    state.total = 1
    render(<AssetGroupsPage />)
    const cell = document.querySelector('[data-slot="group-name-cell"]')
    // Zero intrinsic width: the long name cannot widen the table.
    expect(cell?.className).toContain('w-0')
    expect(cell?.className).toContain('min-w-full')
    expect(cell?.querySelector('a')?.className).toContain('truncate')
  })

  it('has one filter entry and no docked panel', () => {
    render(<AssetGroupsPage />)
    expect(document.querySelectorAll('[data-slot="add-filter"]')).toHaveLength(1)
    expect(document.getElementById('asset-group-filters')).toBeNull()
  })
})

describe('/assets/groups at 390 px', () => {
  const width = window.innerWidth
  const setWidth = (value: number) =>
    Object.defineProperty(window, 'innerWidth', { configurable: true, value })
  beforeEach(() => setWidth(390))
  afterEach(() => setWidth(width))

  const card = (container: HTMLElement) =>
    container.querySelector('[data-slot="mobile-card"]') as HTMLElement

  it.each([
    ['en', 1, '1 not scanned yet'],
    ['vi', 1, '1 chưa được quét'],
    ['en', 2, 'Not scanned yet'],
    ['en', 0, 'None found'],
  ] as const)(
    'the card says what the table says about unscanned assets (%s, %i of 2)',
    async (locale, neverScanned, words) => {
      state.data = [{ ...group('g1', 'payments'), assetCount: 2 }]
      state.neverScanned = { g1: neverScanned }
      state.total = 1
      const { container } = render(
        <SWRConfig value={{ provider: () => new Map() }}>
          <I18nProvider locale={locale}>
            <AssetGroupsPage />
          </I18nProvider>
        </SWRConfig>
      )
      await waitFor(() => expect(card(container)).toHaveTextContent(words))
      // The two counts keep their places.
      const fields = card(container).querySelectorAll('[data-slot="mobile-card-field"] dd')
      expect(Array.from(fields, (f) => f.textContent)).toEqual(['2', '0'])
    }
  )

  it('the card shows a real risk score too', async () => {
    state.data = [{ ...group('g1', 'payments'), assetCount: 2, findingCount: 4, riskScore: 73 }]
    state.total = 1
    const { container } = render(<AssetGroupsPage />)
    await waitFor(() => expect(card(container)).toHaveTextContent(/Risk score\s*73/))
  })
})
