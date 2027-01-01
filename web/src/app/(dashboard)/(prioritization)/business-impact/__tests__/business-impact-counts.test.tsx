import { describe, expect, it, vi } from 'vitest'
import { render, screen, within } from '@testing-library/react'
import userEvent from '@testing-library/user-event'

import BusinessImpactPage from '../page'

vi.mock('next/navigation', () => ({
  useRouter: () => ({ push: vi.fn(), replace: vi.fn(), refresh: vi.fn() }),
  usePathname: () => '/business-impact',
  useSearchParams: () => new URLSearchParams(),
}))
vi.mock('@/components/layout', () => ({
  Main: ({ children }: { children: React.ReactNode }) => <main>{children}</main>,
}))
vi.mock('@/context/tenant-provider', () => ({ useTenant: () => ({ currentTenant: { id: 't1' } }) }))
vi.mock('@/features/dashboard/hooks/use-dashboard-stats', () => ({
  useDashboardStats: () => ({
    stats: { findings: { bySeverity: { critical: 2, high: 3 }, averageCvss: 7.2, total: 9 } },
    isLoading: false,
  }),
}))
const statsQueries: unknown[] = []
const assetFigures: Record<string, unknown> = {
  total: 615,
  withFindings: 4,
  highRiskCount: 1,
  byCriticality: { critical: 2 },
}
vi.mock('@/features/assets/hooks/use-assets', () => ({
  useAssetStats: (q?: unknown) => {
    statsQueries.push(q)
    return {
      stats: assetFigures,
      isLoading: false,
    }
  },
}))
const unit = (id: string, name: string, assets: number, risk: number) => ({
  id,
  name,
  criticality: 'high',
  asset_count: assets,
  finding_count: assets ? 5 : 0,
  critical_finding_count: assets ? 1 : 0,
  avg_risk_score: risk,
})
vi.mock('@/features/business-units/api/use-business-units', () => ({
  useBusinessUnits: () => ({
    data: {
      data: [
        unit('b1', 'Payments', 3, 72),
        unit('b2', 'Legal', 0, 0),
        {
          ...unit('b3', 'Logistics', 4, 0),
          finding_count: null,
          critical_finding_count: null,
        },
      ],
      total: 3,
    },
    isLoading: false,
  }),
}))
vi.mock('@/features/crown-jewels/api/use-crown-jewels', () => ({
  useCrownJewels: () => ({ data: { data: [], total: 0 }, isLoading: false }),
}))

describe('Business impact counts', () => {
  it('counts the assets the inventory lists (its default attribution)', () => {
    render(<BusinessImpactPage />)
    expect(statsQueries.at(-1)).toEqual({ attribution: ['approved'] })
  })

  it('crown jewel rated medium is counted and shown critical', () => {
    assetFigures.byCriticality = { critical: 2, medium: 14 }
    assetFigures.crownJewelsByCriticality = { medium: 3 }
    try {
      render(<BusinessImpactPage />)
      const tile = screen.getByText('Critical assets').closest('[data-slot="metric-tile"]')!
      expect(tile).toHaveTextContent('5')
      expect(tile).toHaveTextContent('3 of them are crown jewels rated lower')
      // The inventory's criticality filter reads the asset's own rating, so a
      // figure that includes crown jewels must not link to a shorter list.
      expect(screen.queryByRole('link', { name: /Critical assets/ })).toBeNull()
      const breakdown = screen.getByTestId('criticality-breakdown')
      expect(within(breakdown).getByTestId('criticality-critical')).toHaveTextContent('5')
      expect(within(breakdown).getByTestId('criticality-medium')).toHaveTextContent('11')
    } finally {
      assetFigures.byCriticality = { critical: 2 }
      delete assetFigures.crownJewelsByCriticality
    }
  })

  it('says a unit has no assets instead of "no open risk"', () => {
    render(<BusinessImpactPage />)
    expect(screen.getAllByTitle(/No assets are assigned to this unit/)).toHaveLength(1)
  })

  it('says a count nobody made is not counted, never 0', () => {
    render(<BusinessImpactPage />)
    const row = screen.getByText('Logistics').closest('tr')!
    expect(within(row).getAllByText('Not counted yet')).toHaveLength(2)
    expect(within(row).getByText('Not known yet')).toBeInTheDocument()
    expect(within(row).queryByText('0')).toBeNull()
  })

  it.each(['Findings', 'Critical findings'])(
    'sorts by %s with the units nobody counted last, both ways',
    async (column) => {
      const user = userEvent.setup()
      render(<BusinessImpactPage />)
      const header = () => screen.getByRole('columnheader', { name: new RegExp(`^${column}`) })
      const names = () =>
        screen.getAllByText(/^(Payments|Legal|Logistics)$/).map((e) => e.textContent)
      const seen = new Set<string>()
      for (let i = 0; i < 2; i++) {
        await user.click(within(header()).getByRole('button'))
        const order = header().getAttribute('aria-sort')!
        seen.add(order)
        expect(names()).toEqual(
          order === 'ascending'
            ? ['Legal', 'Payments', 'Logistics']
            : ['Payments', 'Legal', 'Logistics']
        )
      }
      expect([...seen].sort()).toEqual(['ascending', 'descending'])
    }
  )
})
