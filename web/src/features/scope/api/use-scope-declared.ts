'use client'

import useSWR from 'swr'
import { get } from '@/lib/api/client'
import type { components } from '@/lib/api/generated/api.types'
import { useCurrentTenantId } from '@/context/tenant-provider'
import { usePermissions, Permission } from '@/lib/permissions'
import { ATTENTION_SUMMARY_KEY } from '@/features/assets/components/attention/use-attention-count'

type Summary = components['schemas']['internal_infra_http_handler.AttentionSummaryResponse']

/**
 * Whether the organization has declared a scope (at least one scope entry).
 * `undefined` when that is not known: still loading, the read failed, or the
 * caller may not read the scope.
 *
 * Read from the Needs attention summary, which the asset pages load (their tab
 * strip re-reads it on every visit, so a new entry shows on the next one):
 * no request of its own.
 */
export function useScopeDeclared(): boolean | undefined {
  const tenantId = useCurrentTenantId()
  const { can } = usePermissions()
  const key =
    tenantId && can(Permission.AssetsRead) && can(Permission.ScopeRead)
      ? ATTENTION_SUMMARY_KEY
      : null
  const { data } = useSWR<Summary>(key, (url: string) => get<Summary>(url), {
    revalidateOnFocus: false,
    // A cached answer is not asked for again here.
    revalidateIfStale: false,
  })
  return data?.scope_declared
}
