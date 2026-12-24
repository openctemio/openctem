'use client'

import useSWR from 'swr'
import { adminFetcher } from '@console/lib/admin-api/client'
import { adminMayHave, type AdminIdentity, type AdminOverview } from '../types'

/** The console's attention counts, refreshed every minute while open. */
export function useAdminOverview(enabled = true) {
  return useSWR<AdminOverview>(enabled ? '/overview' : null, adminFetcher, {
    refreshInterval: 60_000,
    keepPreviousData: true,
  })
}

/**
 * How many approval requests wait for this administrator. Read only for one
 * who may decide them (now, or after elevating); the page and its API still
 * check the right.
 */
export function useApprovalsWaiting(admin: AdminIdentity): number {
  const { data } = useAdminOverview(adminMayHave(admin, 'platform.approvals.decide'))
  return data?.requests?.approvals_waiting ?? 0
}
