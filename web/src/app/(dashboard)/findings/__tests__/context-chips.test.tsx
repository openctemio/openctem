/**
 * The Findings list's deep-link context chips (owner report: the "Asset
 * 019feab9…" chip rendered as its own row above the table, pushing the table
 * down, and its X cleared every filter).
 */
import { describe, it, expect, vi, beforeEach } from 'vitest'
import { act, render, screen, fireEvent, within } from '@testing-library/react'

globalThis.ResizeObserver ??= class {
  observe() {}
  unobserve() {}
  disconnect() {}
} as unknown as typeof ResizeObserver

const ASSET_ID = '019feab9-1111-7222-8333-444455556666'
const routerPush = vi.fn()

vi.mock('next/navigation', () => ({
  useRouter: () => ({ push: routerPush, replace: vi.fn(), refresh: vi.fn() }),
  usePathname: () => '/findings',
  useSearchParams: () => new URLSearchParams(window.location.search),
}))

vi.mock('swr', () => ({
  default: vi.fn(() => ({ data: undefined, error: undefined, isLoading: false, mutate: vi.fn() })),
  mutate: vi.fn(),
  useSWRConfig: () => ({ mutate: vi.fn() }),
}))

vi.mock('@/features/findings/api/use-findings-api', () => ({
  useFindingApi: () => ({ data: undefined }),
  useFindingsApi: () => ({
    data: { data: [], total: 0, page: 1, per_page: 20 },
    error: undefined,
    isLoading: false,
    mutate: vi.fn(),
  }),
  useFindingStatsApi: () => ({
    data: { total: 0, by_severity: {}, by_status: {}, open_count: 0 },
    isLoading: false,
    mutate: vi.fn(),
  }),
  buildFindingsExportUrl: () => '#',
  invalidateFindingsCache: vi.fn(),
}))

vi.mock('@/features/config/api/finding-source-api', () => ({
  useFindingSourcesApi: () => ({ data: undefined }),
  groupFindingSourcesByCategory: () => [],
}))

vi.mock('@/context/permission-provider', () => ({
  usePermissions: () => ({ hasPermission: () => true }),
}))
vi.mock('@/features/ai-checks/api/use-ai-usable', () => ({ useAIUsable: () => true }))
vi.mock('@/features/integrations/api/use-tenant-modules', () => ({
  useModuleEnabled: () => true,
}))
vi.mock('@/features/saved-views/components/saved-views-menu', () => ({
  SavedViewsMenu: () => null,
}))
vi.mock('@/components/layout', () => ({
  Main: ({ children }: { children: React.ReactNode }) => <main>{children}</main>,
}))

// Dialogs and drawers are closed and have their own data stacks.
vi.mock('@/features/findings/components/auto-assign-dialog', () => ({
  AutoAssignDialog: () => null,
}))
vi.mock('@/features/findings/components/mark-fixed-dialog', () => ({ MarkFixedDialog: () => null }))
vi.mock('@/features/findings/components/create-ticket-dialog', () => ({
  CreateTicketDialog: () => null,
}))
vi.mock('@/features/remediation-hub/components/add-findings-to-task-dialog', () => ({
  AddFindingsToTaskDialog: () => null,
}))
vi.mock('@/features/findings', async (orig) => ({
  ...(await orig<typeof import('@/features/findings')>()),
  FindingDetailDrawer: () => null,
  CreateFindingDialog: () => null,
}))

// The label resolver: GET /assets/{id} through the tenant-gated hook.
const useAsset = vi.fn()
vi.mock('@/features/assets/hooks/use-assets', () => ({
  useAsset: (id: string | null) => useAsset(id),
}))

vi.mock('@/features/findings/filters/contract', async (orig) => ({
  ...(await orig<typeof import('@/features/findings/filters/contract')>()),
  useFindingFilterContract: () => ({ contract: undefined, isLoading: false, error: undefined }),
}))
vi.mock('@/features/saved-views/api/use-saved-views', async (orig) => ({
  ...(await orig<typeof import('@/features/saved-views/api/use-saved-views')>()),
  useSavedViews: () => ({ views: [], error: undefined, isLoading: false, mutate: vi.fn() }),
}))

vi.mock('@/features/findings/api/use-quick-views', () => ({
  useFindingQuickViews: () => ({ data: undefined }),
  refreshFindingQuickViews: vi.fn(),
}))

import FindingsPage from '../page'

function openAt(search: string) {
  window.history.replaceState(null, '', `/findings${search}`)
}

beforeEach(() => {
  routerPush.mockReset()
  useAsset.mockReset()
  useAsset.mockReturnValue({
    asset: { id: ASSET_ID, name: 'payments-api.prod' },
    isLoading: false,
    error: undefined,
  })
})

describe('Findings context chips', () => {
  it('renders the asset chip in its own row under the toolbar, not inside the toolbar row', () => {
    openAt(`?asset_id=${ASSET_ID}&status=new,confirmed`)
    render(<FindingsPage />)

    const chip = screen.getByTestId('context-chip-asset_id')
    const search = screen.getByLabelText('Search findings')
    const below = screen.getByTestId('data-table-toolbar-below')
    expect(below.contains(chip)).toBe(true)
    // Neither toolbar row (search + views + group; view title + actions)
    // holds a chip, so a chip can never make one taller or shift its controls.
    const toolbarRow = below.previousElementSibling as HTMLElement
    expect(toolbarRow.contains(search)).toBe(true)
    expect(toolbarRow.querySelector('[data-testid="context-filter-chips"]')).toBeNull()
    const primaryRow = screen.getByTestId('findings-toolbar-primary')
    expect(primaryRow.contains(screen.getByTestId('findings-view-title'))).toBe(true)
    expect(primaryRow.querySelector('[data-testid="context-filter-chips"]')).toBeNull()
  })

  it('the row under the toolbar holds the filter chips, Add filter sits on the toolbar row', () => {
    openAt('?status=new')
    render(<FindingsPage />)
    const below = screen.getByTestId('data-table-toolbar-below')
    expect(below.querySelector('[data-testid="context-filter-chips"]')).toBeNull()
    expect(within(below).getByText('Status: New')).toBeInTheDocument()
    expect(within(below).queryByRole('button', { name: /add filter/i })).toBeNull()
    const toolbar = screen.getByTestId('data-table-toolbar')
    expect(within(toolbar).getByRole('button', { name: /add filter/i })).toBeInTheDocument()
  })

  it('shows the asset name, not the raw id', () => {
    openAt(`?asset_id=${ASSET_ID}`)
    render(<FindingsPage />)
    expect(screen.getByTestId('context-chip-asset_id-label')).toHaveTextContent('payments-api.prod')
    expect(screen.queryByText(new RegExp(`${ASSET_ID.slice(0, 8)}…`))).toBeNull()
  })

  it('X removes only the asset filter and keeps the other filters', () => {
    openAt(`?asset_id=${ASSET_ID}&status=new,confirmed&severity=critical`)
    render(<FindingsPage />)

    act(() => {
      fireEvent.click(
        screen.getByRole('button', { name: 'Remove asset filter: payments-api.prod' })
      )
    })

    const params = new URLSearchParams(window.location.search)
    expect(params.get('asset_id')).toBeNull()
    expect(params.get('status')).toBe('new,confirmed')
    expect(params.get('severity')).toBe('critical')
    expect(routerPush).not.toHaveBeenCalled()
    expect(screen.queryByTestId('context-chip-asset_id')).toBeNull()
  })

  it('shows "Unknown asset" when the asset is not visible to the caller', () => {
    useAsset.mockReturnValue({
      asset: null,
      isLoading: false,
      error: Object.assign(new Error('Not found'), { statusCode: 404 }),
    })
    openAt(`?asset_id=${ASSET_ID}`)
    render(<FindingsPage />)
    expect(screen.getByTestId('context-chip-asset_id-label')).toHaveTextContent('Unknown asset')
  })

  it('renders no chips list without a context parameter', () => {
    openAt('?status=new')
    render(<FindingsPage />)
    expect(screen.queryByTestId('context-filter-chips')).toBeNull()
  })
})
