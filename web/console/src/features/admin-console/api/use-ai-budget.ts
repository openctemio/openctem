'use client'

import useSWR from 'swr'
import { adminFetch, adminFetcher } from '@console/lib/admin-api/client'

/** GET /api/v1/admin/tenants/{id}/ai-budget: what an organization's AI work may use in a month. */
export interface AIBudget {
  /** 0: no limit. */
  monthly_tokens: number
  used: number
  left: number
  /** False while the default of the installation holds. */
  set_by_administrator: boolean
  /** False when the installation has the budget switched off. */
  enforced: boolean
  /** The first moment of the next month, in UTC. */
  resets_at: string
  /** The organization calls AI with its own key: the monthly number does not apply to it. */
  own_provider?: boolean
}

const key = (tenantId: string) => `/tenants/${encodeURIComponent(tenantId)}/ai-budget`

/** Any administrator reads it. */
export function useAIBudget(tenantId: string) {
  return useSWR<AIBudget>(tenantId ? key(tenantId) : null, adminFetcher)
}

/** Sets the tokens of each month; 0 = no limit. */
export function saveAIBudget(tenantId: string, tokens: number) {
  return adminFetch<AIBudget>(key(tenantId), { method: 'PUT', body: { monthly_tokens: tokens } })
}

/** The default of the installation holds again. */
export function removeAIBudget(tenantId: string) {
  return adminFetch<AIBudget>(key(tenantId), { method: 'DELETE' })
}
