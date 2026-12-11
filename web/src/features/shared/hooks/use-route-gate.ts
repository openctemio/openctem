'use client'

import { useMemo } from 'react'
import { useTranslation } from '@/context/i18n-provider'
import { usePermissions } from '@/lib/permissions/hooks'
import { routeGate, type ApiRouteKey } from '@/lib/permissions/can-mutate'
import { routeRefusal } from '@/lib/permissions/route-refusal'
import { OPEN_GATE, refuse, type ActionGate } from '../lib/action-gate'

/**
 * Whether the caller may call these mutating routes, with the reason when
 * not. The routes are keyed as in the generated route table, so the gate is
 * the API's own and cannot drift from it.
 */
export function useRouteGate(...routes: ApiRouteKey[]): ActionGate {
  const { t } = useTranslation()
  const { permissions, tenantRole } = usePermissions()
  const joined = JSON.stringify(routes)
  return useMemo(() => {
    for (const key of JSON.parse(joined) as ApiRouteKey[]) {
      const reason = routeRefusal(routeGate(key), permissions, tenantRole, t)
      if (reason) return refuse(reason)
    }
    return OPEN_GATE
  }, [joined, permissions, tenantRole, t])
}
