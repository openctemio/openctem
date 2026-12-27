/**
 * Inventory triage requests (research/124, RFC-054 §15): mark out of scope
 * in bulk (scope exclusions, with a preview), "Not ours" and its undo
 * (attribution decisions), and archive and its undo (asset status). The API
 * decides everything; these are thin calls.
 */

import { post } from '@/lib/api/client'

export interface ExclusionItem {
  exclusion_type: 'domain' | 'subdomain' | 'ip_address' | 'ip_range' | 'cidr' | 'url'
  pattern: string
}

export interface ExclusionPreviewItem extends ExclusionItem {
  /** The caller's visible inventory assets it would match. */
  matched: number
  sample: string[]
  /** Open findings on those assets: what a permanent not_ours or retired exclusion closes. */
  open_findings?: number
  /** Of those, kept open by a person. */
  kept_open_findings?: number
  /** Of the open findings, critical, P0 or KEV: closing them needs `confirmCritical`. */
  critical_findings?: number
  /** Limited data access and not an exact hostname or IP: a closing rule needs full data access. */
  closing_needs_full_access?: boolean
  /** As such a rule it waits for approval by somebody with access to all assets. */
  closing_waits?: boolean
  /** It would wait because it also covers an address the caller cannot see. */
  hidden_address?: boolean
  /** Address, range or CIDR: names resolving to a dedicated address inside it that it also stops scanning. */
  resolving_names?: number
  resolving_sample?: string[]
  /** Name or repository: more assets it leaves out, renamed from it, merged with it or recording it. Not in `matched`. */
  other_names?: number
  other_names_sample?: string[]
  /** A URL of a whole site: web tools leave out everything on its host, `site_targets` more assets than `matched`. */
  whole_site?: boolean
  site_targets?: number
  site_targets_sample?: string[]
  /** A provider's shared front end: only the address is excluded and names served through it keep being scanned. */
  edge?: { class: string; provider: string; address?: string }
  names_unaffected?: boolean
  /** Set when the item would be refused. */
  code?: string
  message?: string
}

export interface ExclusionResult extends ExclusionItem {
  result: 'created' | 'exists' | 'refused'
  id?: string
  /** Only `active` is in effect; `pending` waits for approval and scans can still reach it. */
  status?: string
  /** It waits for approval by somebody with access to all assets. */
  needs_full_access?: boolean
  code?: string
  message?: string
}

export interface BulkExclusionsResponse {
  results: ExclusionResult[]
  created: number
  existing: number
  refused: number
  /** Who can approve the added ones that wait; absent when none waits. */
  approval?: { eligible_approver_count?: number; eligible_approvers?: { name?: string }[] }
}

/** Most items one bulk request takes. */
export const MAX_BULK_EXCLUSIONS = 200

export function previewExclusions(items: ExclusionItem[]) {
  return post<{ items: ExclusionPreviewItem[] }>('/api/v1/scope/exclusions/bulk/preview', { items })
}

/**
 * Why something is out of scope (research/320). Every kind stops scanning;
 * not_ours and retired, when permanent, also close the open findings of what
 * they match (reopened when the exclusion goes).
 */
export type ExclusionKind = 'not_ours' | 'retired' | 'do_not_scan'

export interface CreateExclusionsOptions {
  reason?: string
  kind?: ExclusionKind
  /** ISO time; omitted = until re-included. */
  expiresAt?: string
  /** The person confirmed closing critical, P0 or KEV findings. */
  confirmCritical?: boolean
}

/** 409 code of a closing exclusion that needs the critical-findings confirm. */
export const CLOSES_CRITICAL_CODE = 'EXCLUSION_CLOSES_CRITICAL_FINDINGS'

/**
 * How many critical, P0 or KEV findings a refused closing exclusion would
 * close (409 EXCLUSION_CLOSES_CRITICAL_FINDINGS), or null for any other error.
 */
export function criticalClosuresOf(err: unknown): number | null {
  const e = err as { code?: unknown; details?: unknown } | null | undefined
  if (e?.code !== CLOSES_CRITICAL_CODE) return null
  const n = (e.details as { critical_findings?: unknown } | undefined)?.critical_findings
  return typeof n === 'number' && n > 0 ? n : 1
}

export function createExclusions(items: ExclusionItem[], opts: CreateExclusionsOptions = {}) {
  return post<BulkExclusionsResponse>('/api/v1/scope/exclusions/bulk', {
    items,
    ...(opts.reason ? { reason: opts.reason } : {}),
    ...(opts.kind ? { kind: opts.kind } : {}),
    ...(opts.expiresAt ? { expires_at: opts.expiresAt } : {}),
    ...(opts.confirmCritical ? { confirm_critical: true } : {}),
  })
}

/** Ids one bulk delete takes on every server version. */
const DELETE_CHUNK = 100

/**
 * The undo of createExclusions (widens scope: the client asks for
 * re-authentication). Every id is sent, in chunks, so an undo never leaves
 * part of a batch in place.
 */
export async function deleteExclusions(ids: string[]) {
  for (let i = 0; i < ids.length; i += DELETE_CHUNK) {
    await post('/api/v1/scope/exclusions/bulk/delete', {
      exclusion_ids: ids.slice(i, i + DELETE_CHUNK),
    })
  }
}

/** rejected = "Not ours"; automatic = forget a person's decision (the undo). */
export function decideAttribution(assetIds: string[], state: 'rejected' | 'automatic') {
  return post<{ decided: { asset_id: string }[]; not_found: string[] }>(
    '/api/v1/easm/candidates/decisions',
    { asset_ids: assetIds.slice(0, MAX_BULK_EXCLUSIONS), state }
  )
}

/** Most assets one status change takes. */
export const MAX_BULK_STATUS = 100

/** Archived or retired assets that were seen again stay hidden (at most 100). */
export function keepAssetsHidden(assetIds: string[]) {
  return post<{ updated: number; failed: number }>('/api/v1/assets/bulk/keep-hidden', {
    asset_ids: assetIds.slice(0, MAX_BULK_STATUS),
  })
}

export function setAssetsStatus(assetIds: string[], status: 'active' | 'archived') {
  return post<{ updated: number; failed: number }>('/api/v1/assets/bulk/status', {
    asset_ids: assetIds.slice(0, MAX_BULK_STATUS),
    status,
  })
}
