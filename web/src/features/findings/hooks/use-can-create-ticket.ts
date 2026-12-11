'use client'

import { useModuleEnabled } from '@/features/integrations/api/use-tenant-modules'
import { usePermissions } from '@/context/permission-provider'
import useSWR from 'swr'
import { get } from '@/lib/api/client'
import { useCurrentTenantId } from '@/context/tenant-provider'
import { SWR_REFERENCE } from '@/lib/swr-config'

const TRACKERS_URL = '/api/v1/integrations?category=ticketing&status=connected&per_page=1'

/**
 * Whether a ticket tracker is connected: undefined while it is not known (the
 * list is loading, `enabled` is false, or the caller may not read integrations,
 * in which case the API decides), false when none is connected.
 *
 * Nothing is asked on page load: `enabled` is true only while the surface that
 * needs the answer (the ticket dialog) is open.
 */
export function useTicketTrackerConnected(enabled: boolean): boolean | undefined {
  // The tenant id, not useTenant: this hook runs on pages that render without
  // the organization provider (it never throws).
  const tenantId = useCurrentTenantId()
  const { data, error } = useSWR<{ total?: number; data?: unknown[] }>(
    enabled && tenantId ? TRACKERS_URL : null,
    (url: string) => get<{ total?: number; data?: unknown[] }>(url),
    // Reference data: asked once when a surface that needs it opens, kept for
    // the session, so reopening does not ask again.
    { ...SWR_REFERENCE, revalidateOnFocus: false, shouldRetryOnError: false }
  )
  if (!enabled || error || !data) return undefined
  return (data.total ?? data.data?.length ?? 0) > 0
}

/**
 * Whether the caller may open a tracker ticket for a finding: the
 * integrations module is on and the caller holds findings:write, the gate of
 * POST /findings/{id}/create-ticket. The API is the authority; this only
 * hides an action that would be refused. It asks the API for nothing: whether
 * a tracker is connected is read by the ticket dialog when it opens
 * (`useTicketTrackerConnected`), not on every page load.
 */
export function useCanCreateTicket(): boolean {
  const integrationsEnabled = useModuleEnabled('integrations')
  const { hasPermission } = usePermissions()
  return integrationsEnabled && hasPermission('findings:write')
}
