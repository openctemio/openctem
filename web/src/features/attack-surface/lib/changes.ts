/**
 * Typed attack-surface changes (RFC-080): the kinds, their order and the
 * request URL of GET /api/v1/easm/changes.
 */

/** Every change kind, riskiest first (the API's order). */
export const CHANGE_KINDS = [
  'dns_dangling',
  'exposure_new',
  'port_opened',
  'host_added',
  'host_returned',
  'domain_expiring',
  'cert_expiring',
  'cert_changed',
  'dns_changed',
  'tech_changed',
  'port_closed',
  'host_removed',
] as const

export type ChangeKind = (typeof CHANGE_KINDS)[number]

export function isChangeKind(v: string): v is ChangeKind {
  return (CHANGE_KINDS as readonly string[]).includes(v)
}

/** Windows the page offers, in days (the API allows at most 31). */
export const CHANGE_WINDOWS = [7, 14, 30] as const

export interface ChangeQuery {
  /** An explicit window (a digest link); wins over days. */
  from?: string
  to?: string
  days: number
  kinds: ChangeKind[]
  /** Fold the changes of one kind, detail and asset into one row. */
  grouped?: boolean
  /** Only the changes behind one grouped row. */
  group?: ChangeGroupKey
}

/** What folds changes into one row (the API's group key). */
export interface ChangeGroupKey {
  kind: string
  detail: string
  /** Empty: the changes without an asset. */
  asset_id?: string
  /** The UTC day (YYYY-MM-DD) the group's changes happened on. */
  day?: string
}

/**
 * The window of a request. A relative one starts at a UTC midnight, so the
 * past days are whole (the API keeps their totals); with today it stays
 * within the 31 days the API allows.
 */
function windowParams(q: ChangeQuery, now: Date): URLSearchParams {
  const p = new URLSearchParams()
  if (q.from && q.to) {
    p.set('from', q.from)
    p.set('to', q.to)
    return p
  }
  const days = Math.min(Math.max(q.days, 1), 30)
  const from = new Date(now.getTime() - days * 86_400_000)
  from.setUTCHours(0, 0, 0, 0)
  p.set('from', from.toISOString())
  return p
}

/**
 * Builds the request URL of one page of rows. It does not ask for the totals
 * (they take longer than the rows: changeCountsRequestUrl). now is injectable
 * for tests.
 */
export function changesRequestUrl(q: ChangeQuery, cursor?: string, now: Date = new Date()): string {
  const p = windowParams(q, now)
  p.set('counts', 'false')
  if (q.kinds.length > 0) p.set('kind', q.kinds.join(','))
  if (q.grouped) p.set('grouped', 'true')
  if (q.group) {
    p.set('group_kind', q.group.kind)
    p.set('group_detail', q.group.detail)
    if (q.group.asset_id) p.set('group_asset', q.group.asset_id)
    if (q.group.day) p.set('group_day', q.group.day)
  }
  p.set('limit', '50')
  if (cursor) p.set('cursor', cursor)
  return `/api/v1/easm/changes?${p.toString()}`
}

/** The request URL of the window's totals, by kind, whatever the filter. */
export function changeCountsRequestUrl(q: ChangeQuery, now: Date = new Date()): string {
  const p = windowParams(q, now)
  p.set('limit', '1')
  return `/api/v1/easm/changes?${p.toString()}`
}

/** A valid RFC 3339 time from a URL parameter, or undefined. */
export function parseTime(v: string | null): string | undefined {
  if (!v) return undefined
  const d = new Date(v)
  return Number.isNaN(d.getTime()) ? undefined : d.toISOString()
}
