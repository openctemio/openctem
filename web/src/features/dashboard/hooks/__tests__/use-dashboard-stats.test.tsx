import { describe, it, expect, vi, beforeEach } from 'vitest'
import { renderHook, waitFor } from '@testing-library/react'
import { SWRConfig } from 'swr'
import type { ReactNode } from 'react'

const getMock = vi.fn()
vi.mock('@/lib/api/client', () => ({ get: (...a: unknown[]) => getMock(...a) }))
vi.mock('@/lib/permissions', () => ({
  usePermissions: () => ({ can: () => true }),
  Permission: { DashboardRead: 'dashboard:read' },
}))
vi.mock('@/features/assets/hooks/use-assets', () => ({
  useAssetStats: () => ({ stats: { averageRiskScore: 0 } }),
}))

import { useDashboardStats } from '../use-dashboard-stats'
import { isPartUnavailable } from '../../lib/stats-parts'

const wrapper = ({ children }: { children: ReactNode }) => (
  <SWRConfig value={{ provider: () => new Map(), dedupingInterval: 0 }}>{children}</SWRConfig>
)

const answer = (unavailable: string[]) => ({
  assets: { total: 0, by_type: {}, by_status: {}, risk_score: 0 },
  findings: { total: 0, by_severity: {}, by_status: {}, overdue: 0, average_cvss: 0 },
  repositories: { total: 0, with_findings: 0 },
  recent_activity: [],
  finding_trend: [],
  unavailable,
})

describe('useDashboardStats unavailable parts', () => {
  beforeEach(() => getMock.mockReset())

  it('carries the parts the server could not read', async () => {
    getMock.mockResolvedValue(answer(['findings']))
    const { result } = renderHook(() => useDashboardStats('t1'), { wrapper })
    await waitFor(() => expect(result.current.stats.unavailable).toEqual(['findings']))
    expect(isPartUnavailable(result.current.stats, 'findings')).toBe(true)
    expect(isPartUnavailable(result.current.stats, 'assets')).toBe(false)
  })

  it('has none when everything was read, and tolerates an older answer without the list', async () => {
    getMock.mockResolvedValue({ ...answer([]), unavailable: undefined })
    const { result } = renderHook(() => useDashboardStats('t1'), { wrapper })
    await waitFor(() => expect(getMock).toHaveBeenCalled())
    expect(result.current.stats.unavailable).toEqual([])
    expect(isPartUnavailable(result.current.stats, 'findings')).toBe(false)
  })
})
