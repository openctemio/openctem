'use client'

import { useModuleEnabled } from '@/features/integrations/api/use-tenant-modules'
import { usePermissions } from '@/context/permission-provider'
import useSWR from 'swr'
import { get } from '@/lib/api/client'
import { useCurrentTenantId } from '@/context/tenant-provider'

const TRACKERS_URL = '/api/v1/integrations?category=ticketing&status=connected&per_page=1'

/**
 * Whether a ticket tracker is connected: undefined while it is not known (the
 * list is loading or the caller may not read integrations, in which case the
 * action stays offered and the API decides), false when none is connected.
 * An action that can only fail ("No connected Jira integration") is not
 * offered.
 */
export function useTicketTrackerConnected(enabled: boolean): boolean | undefined {
  // The tenant id, not useTenant: this hook runs on pages that render without
  // the organization provider (it never throws).
  const tenantId = useCurrentTenantId()
  const { data, error } = useSWR<{ total?: number; data?: unknown[] }>(
    enabled && tenantId ? TRACKERS_URL : null,
    (url: string) => get<{ total?: number; data?: unknown[] }>(url),
    { revalidateOnFocus: false, shouldRetryOnError: false }
  )
  if (!enabled || error || !data) return undefined
  return (data.total ?? data.data?.length ?? 0) > 0
}

/**
 * Whether the caller may open a tracker ticket for a finding: the
 * integrations module is on, the caller holds findings:write (the gate of
 * POST /findings/{id}/create-ticket) and a tracker is connected, or not known
 * to be missing. The API is the authority; this only hides an action that
 * would be refused or could only fail.
 */
export function useCanCreateTicket(): boolean {
  const integrationsEnabled = useModuleEnabled('integrations')
  const { hasPermission } = usePermissions()
  const allowed = integrationsEnabled && hasPermission('findings:write')
  const connected = useTicketTrackerConnected(allowed)
  return allowed && connected !== false
}
