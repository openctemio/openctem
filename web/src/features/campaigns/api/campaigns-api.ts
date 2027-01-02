'use client'

/**
 * Campaigns of every kind in one list (server/docs/architecture/campaigns.md).
 * GET /api/v1/campaigns merges the Test (pentest) and Fix (remediation)
 * campaigns the caller may read, each kind through its own access rule; a
 * campaign is created through its kind's own route.
 *
 * The item type narrows the generated contract (every field of the generated
 * schema is optional; the handler always sends kind, id, type, name, status,
 * stage and the timestamps). A compile-time check below fails when the
 * handler drops or retypes a field this page reads.
 */

import useSWR from 'swr'
import { get, post } from '@/lib/api/client'
import type { components } from '@/lib/api/generated/api.types'

export type CampaignKind = 'test' | 'fix'

export const CAMPAIGN_KINDS: readonly CampaignKind[] = ['test', 'fix']

/** The kind-neutral step a campaign is at (campaign.Stage). */
export type CampaignStage =
  'plan' | 'work' | 'report' | 'verify' | 'follow_up' | 'closed' | 'on_hold' | 'canceled'

/** Type keys per kind (server/pkg/domain/campaign/types.go), the default first. */
export const CAMPAIGN_TYPES: Record<CampaignKind, readonly string[]> = {
  test: [
    'pentest',
    'red_team',
    'bug_bounty',
    'vuln_assessment',
    'cloud_review',
    'third_party',
    'due_diligence',
    'automated',
  ],
  fix: ['fix', 'emergency'],
}

/**
 * The types the new campaign dialog offers, the default first. A type is
 * offered only when it changes what the platform does or asks; the others stay
 * valid keys (old campaigns, the API, the list filter) but are not offered.
 */
export const OFFERED_TYPES: Record<CampaignKind, readonly string[]> = {
  test: ['pentest', 'red_team', 'vuln_assessment', 'cloud_review'],
  fix: ['fix', 'emergency'],
}

/** The kind a type key belongs to; undefined for a key this build does not know. */
export function kindOfType(type: string): CampaignKind | undefined {
  return CAMPAIGN_KINDS.find((k) => CAMPAIGN_TYPES[k].includes(type))
}

export interface CampaignListItem {
  kind: CampaignKind
  id: string
  /** Type key (pentest, red_team, ..., fix, emergency). */
  type: string
  name: string
  /** The kind's own stored status. */
  status: string
  stage: CampaignStage
  start_date?: string
  /** End of a Test campaign's window, or a Fix campaign's due date. */
  end_date?: string
  lead_id?: string
  lead_name?: string
  /** Percent; omitted when the caller may not see it (a campaign client). */
  progress?: number
  /** Fix: live tasks in the caller's scope. */
  open_items?: number
  /** The caller's role on a Test campaign team. */
  my_role?: string
  created_at: string
  updated_at: string
}

type WireItem = Required<components['schemas']['internal_infra_http_handler.CampaignListItem']>
type Assert<T extends true> = T
/** True when every field read here exists on the wire item with a compatible type. */
export type CampaignItemMatchesContract = Assert<
  {
    [K in keyof CampaignListItem]-?: K extends keyof WireItem
      ? NonNullable<CampaignListItem[K]> extends WireItem[K]
        ? true
        : false
      : false
  }[keyof CampaignListItem]
>

export interface CampaignListResponse {
  data: CampaignListItem[]
  total: number
  page: number
  per_page: number
  total_pages: number
  /** The kinds this caller may list. */
  kinds: CampaignKind[]
}

/** The list's tabs and the stages each one shows. */
export type CampaignTab = 'active' | 'planned' | 'closed'

export const CAMPAIGN_TABS: readonly CampaignTab[] = ['active', 'planned', 'closed']

export const TAB_STAGES: Record<CampaignTab, readonly CampaignStage[]> = {
  active: ['work', 'report', 'verify', 'follow_up', 'on_hold'],
  planned: ['plan'],
  closed: ['closed', 'canceled'],
}

export const CAMPAIGNS_URL = '/api/v1/campaigns'

export interface CampaignListQuery {
  tab: CampaignTab
  kind?: CampaignKind | ''
  types?: readonly string[]
  search?: string
  page?: number
  perPage?: number
}

export function campaignListUrl(q: CampaignListQuery): string {
  const p = new URLSearchParams()
  if (q.kind) p.set('kind', q.kind)
  if (q.types?.length) p.set('type', q.types.join(','))
  p.set('stage', TAB_STAGES[q.tab].join(','))
  if (q.search?.trim()) p.set('search', q.search.trim())
  p.set('page', String(q.page ?? 1))
  p.set('per_page', String(q.perPage ?? 25))
  return `${CAMPAIGNS_URL}?${p.toString()}`
}

export function useCampaigns(q: CampaignListQuery) {
  return useSWR<CampaignListResponse>(campaignListUrl(q), get, { keepPreviousData: true })
}

/**
 * Campaigns per tab, with the same kind, type and search as the list: one
 * row each, read only for the tabs that are not open (the open tab's count
 * is its own list's total). `known` holds counts this page has already read,
 * which are not asked for again. Null when a count could not be read.
 */
export function useCampaignTabCounts(
  q: Omit<CampaignListQuery, 'tab' | 'page' | 'perPage'>,
  open: CampaignTab,
  openTotal: number | undefined,
  known: Partial<Record<CampaignTab, number>> = {}
): Partial<Record<CampaignTab, number | null>> {
  const read = (tab: CampaignTab) =>
    tab === open || known[tab] !== undefined
      ? null
      : campaignListUrl({ ...q, tab, page: 1, perPage: 1 })
  const active = useSWR<CampaignListResponse>(read('active'), get)
  const planned = useSWR<CampaignListResponse>(read('planned'), get)
  const closed = useSWR<CampaignListResponse>(read('closed'), get)
  const pick = (tab: CampaignTab, r: { data?: CampaignListResponse; error?: unknown }) =>
    tab === open ? openTotal : (known[tab] ?? r.data?.total ?? (r.error ? null : undefined))
  return {
    active: pick('active', active),
    planned: pick('planned', planned),
    closed: pick('closed', closed),
  }
}

/** The detail page of a campaign of either kind. */
export function campaignDetailHref(_kind: CampaignKind, id: string): string {
  return '/campaigns/' + encodeURIComponent(id)
}

/** Which kind a campaign id is (GET /api/v1/campaigns/{id}); a 404 for anything the person may not read. */
export function useCampaignKind(id: string) {
  return useSWR<{ kind: CampaignKind; id: string; name: string }>(
    id ? `/api/v1/campaigns/${encodeURIComponent(id)}` : null,
    get,
    { shouldRetryOnError: false }
  )
}

/** The create route of each kind. */
const CREATE_URL: Record<CampaignKind, string> = {
  test: '/api/v1/pentest/campaigns',
  fix: '/api/v1/remediation/campaigns/',
}

export interface NewCampaign {
  kind: CampaignKind
  type: string
  name: string
  /** YYYY-MM-DD */
  start?: string
  /** YYYY-MM-DD: a Test campaign's end, a Fix campaign's due date. */
  end?: string
  /** What is tested (target keys); a Test campaign's checklists start from them. */
  targets?: readonly string[]
}

/** Creates a campaign through its kind's own route; returns its id. */
export async function createCampaign(c: NewCampaign): Promise<string> {
  const body: Record<string, string | readonly string[]> = { type: c.type, name: c.name.trim() }
  if (c.kind === 'test' && c.targets?.length) body.targets = c.targets
  if (c.start) body.start_date = c.start
  if (c.end) body[c.kind === 'test' ? 'end_date' : 'due_date'] = c.end
  const created = await post<{ id: string }>(CREATE_URL[c.kind], body)
  return created.id
}
