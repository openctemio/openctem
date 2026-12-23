/**
 * Whether the Jira connections work, line by line
 * (server/docs/specs/ticketing-connection-page.md).
 */
import useSWR from 'swr'
import { get } from '@/lib/api/client'
import { useCurrentTenantId } from '@/context/tenant-provider'

export type StatusLineId =
  'login' | 'rights' | 'to_jira' | 'from_jira' | 'last_ticket' | 'last_problem'

export interface StatusLine {
  id: StatusLineId
  result: 'good' | 'problem' | 'neutral' | 'waiting' | 'off'
  code: string
  at?: string
  status_code?: string
  rights?: string[]
  /** Missing rights the console has no name for. */
  more_rights?: number
  every_seconds?: number
  project?: string
  ticket_key?: string
  ticket_url?: string
  kind?: string
  issue_type?: string
  fields?: string[]
  waiting?: number
}

export interface ConnectionStatus {
  integration_id: string
  state: 'working' | 'needs_attention' | 'not_working' | 'disconnected'
  login_proven_at?: string
  /** The newest proof of the login is too old to count, or there is none. */
  check_due: boolean
  lines: StatusLine[]
}

/** The state of every Jira connection, in one request. */
export function useTicketingStatusList(enabled = true) {
  const tenantId = useCurrentTenantId()
  return useSWR<{ connections: ConnectionStatus[] }>(
    enabled && tenantId ? '/api/v1/integrations/ticketing-status' : null,
    (url: string) => get<{ connections: ConnectionStatus[] }>(url),
    { shouldRetryOnError: false }
  )
}
