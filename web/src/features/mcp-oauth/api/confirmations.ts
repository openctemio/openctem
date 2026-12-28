/**
 * Write-action confirmations (RFC-062 §10): an AI application asked to change
 * data; nothing happens until the person approves the exact action here.
 */

import { csrfFetch } from '@/lib/api/client'

export interface McpConfirmation {
  id: string
  tool: string
  /** What will happen, described by the server. */
  summary: string
  client_name: string
  status: 'pending' | 'approved' | 'denied' | 'used'
  expired: boolean
  expires_at: string
  /** The summary as a stable code (mcp.add_finding_comment); absent on older confirmations. */
  summary_code?: string
  /** Typed values of summary_code; which ones depends on the code. */
  summary_params?: Record<string, unknown>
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

/**
 * What became of the answer: saved, too late (answered or expired), refused
 * because the campaign is closed to AI, not saved, or what changed since.
 */
export type Decision = 'done' | 'not_open' | 'restricted' | 'failed' | ConfirmationChange

export async function decideConfirmation(id: string, approve: boolean): Promise<Decision> {
  const r = await csrfFetch(`${base(id)}/${approve ? 'approve' : 'deny'}`, {
    method: 'POST',
  }).catch(() => null)
  if (r?.ok) return 'done'
  if (r?.status === 404) return 'not_open'
  if (r?.status === 409) {
    const e = (await r.json().catch(() => null)) as {
      code?: string
      details?: Partial<ConfirmationChange>
    } | null
    if (e?.code === 'CONFIRMATION_CHANGED')
      return {
        count: e.details?.count ?? 0,
        findings: e.details?.findings ?? [],
        follows: e.details?.follows ?? [],
      }
    if (e?.code === 'CONFIRMATION_RESTRICTED') return 'restricted'
  }
  return 'failed'
}
