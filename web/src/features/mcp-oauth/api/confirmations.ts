/**
 * Write-action confirmations (RFC-062 §10): an AI application asked to change
 * data; nothing happens until the person approves the exact action here, and
 * then the server carries it out.
 */

import { csrfFetch } from '@/lib/api/client'
import { requestStepUp, STEP_UP_REQUIRED_CODE, stepUpPromptOf } from '@/lib/api/step-up'

import type { ChangeRecord } from '../lib/change-view'

/** What became of a change; counts are its records by outcome. */
export interface ConfirmationResult {
  outcome: 'done' | 'partly' | 'nothing_changed' | 'failed' | 'unknown'
  counts?: Partial<Record<'done' | 'asked' | 'left_out' | 'failed', number>>
  /** code: why a record was not changed. */
  records?: { id: string; outcome: string; code?: string }[]
}

export interface McpConfirmation {
  id: string
  tool: string
  /** What will happen, described by the server. */
  summary: string
  client_name: string
  /** unknown: the server stopped while it carried the change out. */
  status: 'pending' | 'denied' | 'expired' | 'running' | 'used' | 'unknown'
  /** The version of the change; Confirm sends back the one the person saw. */
  digest: string
  result?: ConfirmationResult
  expired: boolean
  expires_at: string
  /** The summary as a stable code (mcp.add_finding_comment); absent on older confirmations. */
  summary_code?: string
  /** Typed values of summary_code; which ones depends on the code. */
  summary_params?: Record<string, unknown>
  /** The server asked only because of the person's own "Ask before each change". */
  own_setting_asks?: boolean
}

const base = (id: string) => `/api/v1/mcp-access/confirmations/${encodeURIComponent(id)}`

export async function fetchConfirmation(id: string): Promise<McpConfirmation | null> {
  const r = await csrfFetch(base(id), { method: 'GET' })
  if (r.status === 404) return null
  if (!r.ok) throw new Error('Could not load the request')
  return (await r.json()) as McpConfirmation
}

/** A finding as the page lists it. */
export interface ShownFinding {
  id: string
  title: string
  severity: string
}

/** The findings of one part of the list; one that is gone is left out. */
export async function fetchShownFindings(ids: string[]): Promise<ShownFinding[]> {
  const r = await csrfFetch(
    `/api/v1/findings?id=${ids.map(encodeURIComponent).join(',')}&per_page=${ids.length}`,
    { method: 'GET' }
  )
  if (!r.ok) throw new Error('Could not load the findings')
  const { data } = (await r.json()) as {
    data?: { id: string; title?: string; message?: string; severity: string }[]
  }
  const at = new Map(ids.map((id, i) => [id, i]))
  return (data ?? [])
    .map((f) => ({ id: f.id, title: f.title || f.message || f.id, severity: f.severity }))
    .sort((a, b) => (at.get(a.id) ?? 0) - (at.get(b.id) ?? 0))
}

/** What is no longer as the page showed it (409 CONFIRMATION_CHANGED). */
export interface ConfirmationChange {
  count: number
  findings: { id: string; title?: string; reason: string; now?: string }[]
  follows: string[]
}

/** Every record of a waiting change, with its values before and after. */
export async function fetchChangeRecords(id: string): Promise<ChangeRecord[]> {
  const r = await csrfFetch(`${base(id)}/records`, { method: 'GET' })
  if (!r.ok) throw new Error('Could not load the records')
  const { records } = (await r.json()) as {
    records?: (Omit<ChangeRecord, 'name'> & { name?: string })[]
  }
  return (records ?? []).map((x) => ({ ...x, name: x.name || x.id }))
}

/**
 * What became of the answer: refused; carried out or under way (`made`);
 * nothing done because it is another change now, to look at again (`now`) or
 * not possible any more (`changed`); or a reason why nothing was done.
 */
export type Decision =
  | { denied: true }
  | { made: McpConfirmation }
  | { now: McpConfirmation }
  | { changed: ConfirmationChange }
  | { error: DecisionError }

export type DecisionError = 'not_open' | 'restricted' | 'ended' | 'limited' | 'sign_in' | 'failed'

interface Refusal {
  code?: string
  details?: Partial<ConfirmationChange> & { confirmation?: McpConfirmation }
}

export async function denyConfirmation(id: string): Promise<Decision> {
  const r = await csrfFetch(`${base(id)}/deny`, { method: 'POST' }).catch(() => null)
  if (r?.ok) return { denied: true }
  return { error: r?.status === 404 ? 'not_open' : 'failed' }
}

/** Carries out the version `digest` of the change, as the person saw it. */
export async function approveConfirmation(
  id: string,
  digest: string,
  /** The records ticked, where the person picks; all of them otherwise. */
  records?: string[],
  signedIn = false
): Promise<Decision> {
  const r = await csrfFetch(`${base(id)}/approve`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ digest, records }),
  }).catch(() => null)
  if (r?.ok) return { made: (await r.json()) as McpConfirmation }
  if (r?.status === 404) return { error: 'not_open' }
  if (r?.status === 429) return { error: 'limited' }
  const e = ((await r?.json().catch(() => null)) ?? {}) as Refusal
  if (r?.status === 403 && e.code === STEP_UP_REQUIRED_CODE) {
    if (signedIn || !(await requestStepUp(stepUpPromptOf(e.details as Record<string, unknown>))))
      return { error: 'sign_in' }
    return approveConfirmation(id, digest, records, true)
  }
  if (r?.status === 409) {
    if (e.code === 'CONFIRMATION_RESTRICTED') return { error: 'restricted' }
    if (e.code === 'CONFIRMATION_ENDED') return { error: 'ended' }
    if (e.details?.confirmation) return { now: e.details.confirmation }
    if (e.code === 'CONFIRMATION_CHANGED')
      return {
        changed: {
          count: e.details?.count ?? 0,
          findings: e.details?.findings ?? [],
          follows: e.details?.follows ?? [],
        },
      }
  }
  // It may have been carried out although the answer was lost.
  const now = await fetchConfirmation(id).catch(() => null)
  return now && now.status !== 'pending' && now.status !== 'expired'
    ? { made: now }
    : { error: 'failed' }
}
