/**
 * Where a finding's ticket goes and what the tracker receives, before it is
 * created (server/docs/specs/ticket-options.md).
 */
import useSWR from 'swr'
import { get } from '@/lib/api/client'
import { useCurrentTenantId } from '@/context/tenant-provider'

export interface TicketDestination {
  integration_id: string
  project_key: string
  issue_type_id?: string
  issue_type: string
}

export interface TicketProject {
  integration_id: string
  integration_name: string
  site: string
  project_key: string
  types: { id?: string; name: string }[]
  mapped: boolean
}

export interface TicketOptions {
  /** Why the finding cannot be sent. */
  refusal?: string
  campaign_id?: string
  tickets: { key: string; url: string }[]
  projects: TicketProject[]
  /** Absent when a person must choose. */
  chosen?: TicketDestination
  sends?: {
    level: 'title_only' | 'summary' | 'full'
    fields: { name: string; value: string }[]
    left_out?: string[]
  }
  /** Automations would not create this one. */
  below_policy: boolean
}

export function useTicketOptions(findingId: string, open: boolean, pick?: TicketDestination) {
  const tenantId = useCurrentTenantId()
  const query = pick ? `?${new URLSearchParams({ ...pick })}` : ''
  const key =
    open && tenantId
      ? `/api/v1/findings/${encodeURIComponent(findingId)}/ticket-options${query}`
      : null
  return useSWR<TicketOptions>(key, (url: string) => get<TicketOptions>(url), {
    keepPreviousData: true,
    revalidateOnFocus: false,
    shouldRetryOnError: false,
  })
}
