'use client'

import useSWR from 'swr'
import { get } from '@/lib/api/client'
import { useCurrentTenantId } from '@/context/tenant-provider'
import { usePermissions, Permission } from '@/lib/permissions'
import type { ApiScopeTargetListResponse } from './scope-api.types'

/**
 * Whether the organization has declared a scope (at least one scope entry).
 * `undefined` when that is not known: still loading, the read failed, or the
 * caller may not read the scope.
 */
export function useScopeDeclared(): boolean | undefined {
  const tenantId = useCurrentTenantId()
  const { can } = usePermissions()
  const key =
    tenantId && can(Permission.ScopeRead)
      ? (['/api/v1/scope/targets?per_page=1', tenantId] as const)
      : null
  const { data } = useSWR(key, ([url]) => get<ApiScopeTargetListResponse>(url), {
    revalidateOnFocus: false,
  })
  return data?.total === undefined ? undefined : data.total > 0
}
