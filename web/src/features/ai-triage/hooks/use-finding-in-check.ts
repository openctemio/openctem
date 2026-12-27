'use client'

/**
 * Where a large AI work stands with one finding
 * (GET /findings/{id}/ai-check, docs/specs/ai-check-findings.md). Asked again
 * every 30 seconds only while such a work is to ask about it. As the rest of the
 * AI on a finding's page, nothing is asked without ai_triage:read.
 */
import useSWR from 'swr'

import { usePermissionsSafe } from '@/context/permission-provider'
import { useCurrentTenantId } from '@/context/tenant-provider'
import { get } from '@/lib/api/client'
import { Permission } from '@/lib/permissions/constants'

export interface FindingInCheck {
  at_it: boolean
  state?: 'waiting' | 'working' | 'on_hold'
  /** Why it is on hold, as the work names it. */
  reason?: string
  since?: string
  /** Only for who may open the work. */
  check_id?: string
}

// At module scope: SWR restarts its timer when the function changes.
const askAgain = (now?: FindingInCheck) => (now?.state ? 30_000 : 0)

export function useFindingInCheck(findingId: string): FindingInCheck | undefined {
  const tenant = useCurrentTenantId()
  const mayRead = usePermissionsSafe().hasPermission(Permission.AITriageRead)
  const { data } = useSWR<FindingInCheck>(
    tenant && mayRead ? `/api/v1/findings/${encodeURIComponent(findingId)}/ai-check` : null,
    (url: string) => get<FindingInCheck>(url),
    { refreshInterval: askAgain, shouldRetryOnError: false }
  )
  return data
}
