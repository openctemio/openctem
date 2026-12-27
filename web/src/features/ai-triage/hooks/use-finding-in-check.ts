'use client'

/**
 * Where a large AI work stands with one finding
 * (GET /findings/{id}/ai-check, docs/specs/ai-check-findings.md). Asked again
 * every 30 seconds only while such a work is to ask about it.
 */
import useSWR from 'swr'

import { usePermissionsSafe } from '@/context/permission-provider'
import { useCurrentTenantId } from '@/context/tenant-provider'
import { useModuleEnabled } from '@/features/integrations/api/use-tenant-modules'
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
  // Whoever may read the finding sees that the AI is at it. Without the
  // module the API refuses the read: no request then.
  const moduleOn = useModuleEnabled('ai_triage')
  const mayRead = usePermissionsSafe().hasPermission(Permission.FindingsRead) && moduleOn
  const { data } = useSWR<FindingInCheck>(
    tenant && mayRead ? `/api/v1/findings/${encodeURIComponent(findingId)}/ai-check` : null,
    (url: string) => get<FindingInCheck>(url),
    { refreshInterval: askAgain, shouldRetryOnError: false }
  )
  return data
}
