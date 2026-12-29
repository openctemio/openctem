import { render, screen } from '@testing-library/react'
import { beforeEach, describe, expect, it, vi } from 'vitest'

let data: Record<string, number | null>
vi.mock('../../hooks/use-ctem-dashboard', () => ({
  useDataQuality: () => ({ data, error: undefined, isLoading: false, mutate: vi.fn() }),
}))
vi.mock('next/navigation', () => ({ useRouter: () => ({ push: vi.fn() }) }))
vi.mock('@/context/tenant-provider', () => ({ useTenant: () => ({ currentTenant: { id: 't1' } }) }))
vi.mock('@/lib/permissions', () => ({
  usePermissions: () => ({ can: () => true }),
  Permission: { DashboardRead: 'dashboard:read' },
}))

import { DataQualityView } from '../data-quality-view'

const EMPTY = {
  asset_ownership_pct: null,
  finding_evidence_pct: null,
  median_last_seen_days: null,
  deduplication_rate: null,
  median_last_seen_age_hours: null,
  stale_asset_pct: null,
  total_assets: 0,
  total_findings: 0,
}

describe('DataQualityView', () => {
  beforeEach(() => {
    data = { ...EMPTY }
  })

  it('an empty organization is neither on track nor off track', () => {
    render(<DataQualityView />)
    expect(screen.getAllByText('Not measured')).toHaveLength(4)
    expect(screen.getAllByText('No assets you can see yet')).toHaveLength(3)
    expect(screen.getByText('No findings you can see yet')).toBeInTheDocument()
    expect(screen.queryByText('On track')).toBeNull()
    expect(screen.queryByText('Off track')).toBeNull()
    expect(screen.queryByText(/^0(%|\.0h|d)$/)).toBeNull()
  })

  it('a measured 0% stays a 0%', () => {
    data = { ...EMPTY, total_assets: 5, stale_asset_pct: 0, median_last_seen_age_hours: 2 }
    render(<DataQualityView />)
    expect(screen.getByText('0%')).toBeInTheDocument()
    expect(screen.getAllByText('On track')).toHaveLength(2)
  })
})
