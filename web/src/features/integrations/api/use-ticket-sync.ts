/**
 * Whether findings follow their tickets on one Jira connection, and how
 * changes arrive from Jira now
 * (server/docs/specs/jira-changes-without-webhook.md).
 */
import useSWR from 'swr'
import { mutate } from '@/lib/swr-mutate'
import { get, put } from '@/lib/api/client'
import { useTenant } from '@/context/tenant-provider'

export type JiraChangesProblem =
  | 'not_connected'
  | 'no_token'
  | 'login_refused'
  | 'no_access'
  | 'project_not_visible'
  | 'no_project'
  | 'not_supported'
  | 'too_many_requests'
  | 'unreachable'
  | 'not_applied'
  | 'late'

export interface ChangesFromJira {
  state: 'off' | 'paused' | 'waiting' | 'starting' | 'on' | 'problem'
  via?: 'reading' | 'webhook'
  read_every_seconds?: number
  last_read_at: string | null
  last_message_at: string | null
  /** A signed message arrived while the switch was off. */
  last_ignored_message_at: string | null
  problem?: JiraChangesProblem
  problem_project?: string
}

export interface TicketSync {
  finding_follows_ticket: boolean
  changes_from_jira: ChangesFromJira
}

const ticketSyncPath = (integrationId: string) =>
  `/api/v1/integrations/${encodeURIComponent(integrationId)}/ticket-sync`

export function useTicketSync(integrationId: string, enabled = true) {
  const { currentTenant } = useTenant()
  const key = currentTenant && enabled ? ticketSyncPath(integrationId) : null
  return useSWR<TicketSync>(key, (u: string) => get<TicketSync>(u), {
    shouldRetryOnError: false,
  })
}

/** Turn "findings follow tickets" on or off; everything else stays. */
export async function setFindingFollowsTicket(integrationId: string, on: boolean) {
  const res = await put<TicketSync>(ticketSyncPath(integrationId), { finding_follows_ticket: on })
  await mutate(ticketSyncPath(integrationId), res, { revalidate: false })
  return res
}

/** Read the state again, after a webhook secret was saved. */
export function refreshTicketSync(integrationId: string) {
  return mutate(ticketSyncPath(integrationId))
}
