/**
 * A dashboard figure that the server could not read shows "Couldn't load these
 * figures" with Retry in its card, never an empty chart or a zero; the other
 * cards keep their figures.
 */
import { describe, it, expect, vi, beforeEach } from 'vitest'
import { render, screen } from '@testing-library/react'
import userEvent from '@testing-library/user-event'

globalThis.ResizeObserver ??= class {
  observe() {}
  unobserve() {}
  disconnect() {}
} as unknown as typeof ResizeObserver

vi.mock('next/navigation', () => ({
  useRouter: () => ({ push: vi.fn(), replace: vi.fn(), refresh: vi.fn() }),
  usePathname: () => '/exposures',
  useSearchParams: () => new URLSearchParams(),
}))
vi.mock('@/context/tenant-provider', () => ({
  useTenant: () => ({ currentTenant: { id: 't1' } }),
}))
const retry = vi.fn()
let unavailable: string[] = []
vi.mock('@/features/dashboard/hooks/use-dashboard-stats', async (orig) => ({
  ...(await orig<typeof import('@/features/dashboard/hooks/use-dashboard-stats')>()),
  useDashboardStats: () => ({
    stats: {
      assets: { total: 3, byType: { domain: 3 } },
      findingTrend: [],
      unavailable,
    },
    isLoading: false,
    mutate: retry,
  }),
}))
vi.mock('@/features/vulnerabilities', () => ({ VulnerabilityCatalogTab: () => null }))
vi.mock('@/features/exposures/hooks', async (orig) => ({
  ...(await orig<typeof import('@/features/exposures/hooks')>()),
  useFindingTypeStats: () => ({
    stats: {
      total: 4,
      bySeverity: { critical: 1, high: 1, medium: 1, low: 1, info: 0 },
      byStatus: {},
      openCount: 4,
      riskScore: 10,
      scoped: true,
    },
    isLoading: false,
    error: undefined,
    mutate: vi.fn(),
  }),
}))

import VulnerabilitiesPage from '../vulnerabilities/page'

beforeEach(() => {
  retry.mockReset()
  unavailable = []
})

describe('a dashboard part that could not be read', () => {
  it('shows the error with Retry in the trend card and keeps the other card', async () => {
    unavailable = ['finding_trend']
    render(<VulnerabilitiesPage />)
    const trend = screen.getByText('Finding trend').closest('[data-slot="card"]') as HTMLElement
    expect(trend).toBeInTheDocument()
    expect(trend.textContent).toMatch(/Couldn't load these figures/i)
    expect(trend.textContent).not.toMatch(/Run scans to start tracking/i)
    await userEvent.click(trend.querySelector('button') as HTMLElement)
    expect(retry).toHaveBeenCalled()
    // the severity card of the same page still shows its own figures
    expect(screen.getAllByText(/Couldn't load these figures/i)).toHaveLength(1)
  })

  it('shows the plain empty hint, not an error, when the trend was read and is empty', () => {
    render(<VulnerabilitiesPage />)
    expect(screen.queryByText(/Couldn't load these figures/i)).not.toBeInTheDocument()
  })
})
