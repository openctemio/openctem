/** The findings table says since when an open finding was not seen. */
import { describe, it, expect, vi, beforeEach } from 'vitest'
import { render, screen } from '@testing-library/react'

globalThis.ResizeObserver ??= class {
  observe() {}
  unobserve() {}
  disconnect() {}
} as unknown as typeof ResizeObserver

const routerPush = vi.fn()

const ROWS = [
  {
    id: 'f1',
    title: 'Outdated PHP',
    message: 'Outdated PHP',
    severity: 'high',
    status: 'new',
    tool_name: 'nuclei',
    observation: 'stale',
    last_seen_at: '2026-11-05T09:00:00Z',
    created_at: '2026-10-01T09:00:00Z',
    updated_at: '2026-11-05T09:00:00Z',
  },
]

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

vi.mock('@/features/findings/api/use-findings-api', async (orig) => ({
  ...(await orig<typeof import('@/features/findings/api/use-findings-api')>()),
  useFindingApi: () => ({ data: undefined }),
  useFindingsApi: () => ({
    data: { data: ROWS, total: 1, page: 1, per_page: 20 },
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

vi.mock('@/features/findings/components/lifecycle/finding-sub-status', () => ({
  FindingSubStatus: () => null,
}))

import FindingsPage from '../page'

beforeEach(() => {
  useAsset.mockReturnValue({ asset: null, isLoading: false, error: undefined })
  window.history.replaceState(null, '', '/findings')
})

describe('Findings list, not seen', () => {
  it('marks the row with the date it was last seen', () => {
    render(<FindingsPage />)
    expect(screen.getAllByText(/^Not seen since .*2026/).length).toBeGreaterThan(0)
  })
})
