/**
 * The overview's recent activity lists changes only, so views and identity
 * confirmations do not push real changes off the list.
 */
import { describe, expect, it, vi } from 'vitest'
import { render } from '@testing-library/react'

const queries = vi.hoisted(() => [] as unknown[])
const empty = vi.hoisted(() => () => ({
  data: undefined,
  isLoading: false,
  mutate: () => undefined,
}))
vi.mock('../api/use-admin-audit', () => ({
  useAdminAuditLogs: (query: unknown) => {
    queries.push(query)
    return empty()
  },
}))
vi.mock('../api/use-admin-overview', () => ({ useAdminOverview: empty }))
vi.mock('../api/use-admin-system', () => ({ useAdminSystem: empty }))
vi.mock('../api/use-admin-operations', () => ({ useAdminOperations: empty }))
vi.mock('../api/use-platform-settings', () => ({
  useAlertDestinations: empty,
  useLeakedClearFields: empty,
}))
vi.mock('../components/feed-freshness-banner', () => ({ useFeedFreshness: empty }))
vi.mock('../components/admin-console-shell', () => ({
  useAdmin: () => ({ id: '1', email: 'a@example.com', name: 'A', role: 'readonly' }),
}))
vi.mock('../components/admin-activity-table', () => ({ AdminActivityTable: () => null }))

import AdminOverviewPage from '../../../app/(console)/page'

describe('overview recent activity', () => {
  it('asks for changes only', () => {
    render(<AdminOverviewPage />)
    expect(queries[0]).toEqual({ page: 1, perPage: 10, kind: 'changes' })
  })
})
