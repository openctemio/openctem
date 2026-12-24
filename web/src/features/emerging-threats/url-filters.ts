/**
 * The emerging-threat list's tab and filters in the page URL, so a view can be
 * linked to (a dashboard row opens `/emerging-threats?view=affected&level=immediate`)
 * and survives a reload. The parameter names are the list API's own (`view`,
 * `level`, `state`, `exposure=internet`, `kev=true`, `search`, `page`,
 * `per_page`), so the address bar and the request agree. A value the API would
 * refuse (an unknown level, a state the tab does not hold, a page that is not a
 * positive number) falls back to the default, and a default value is left out
 * of the URL.
 *
 * Links from before the tabs keep working: `state=resolved` and
 * `state=not_affected` open Closed, `tier=possible` opens Can't tell.
 */

import { DEFAULT_PER_PAGE } from './api'
import {
  LEVELS,
  THREAT_VIEWS,
  VIEW_STATES,
  type AlertLevel,
  type AlertState,
  type ListFilters,
  type ThreatView,
} from './types'

export const DEFAULT_VIEW: ThreatView = 'affected'
const MAX_PER_PAGE = 100
const KEYS = [
  'view',
  'level',
  'state',
  'tier',
  'exposure',
  'kev',
  'search',
  'page',
  'per_page',
] as const
const DIGITS = /^\d+$/

/** Every filter of the list, defaults filled in. */
export type ListQuery = Required<Omit<ListFilters, 'level' | 'state'>> &
  Pick<ListFilters, 'level' | 'state'>

function positive(raw: string | null, max: number, fallback: number): number {
  if (!raw || !DIGITS.test(raw)) return fallback
  const n = Number(raw)
  return n >= 1 && n <= max ? n : fallback
}

function viewOf(params: URLSearchParams): ThreatView {
  const view = params.get('view') as ThreatView | null
  if (view && THREAT_VIEWS.includes(view)) return view
  if (VIEW_STATES.closed.includes(params.get('state') as AlertState)) return 'closed'
  return params.get('tier') === 'possible' ? 'unsure' : DEFAULT_VIEW
}

/** The list filters a URL query carries. */
export function parseListQuery(params: URLSearchParams): ListQuery {
  const view = viewOf(params)
  const level = params.get('level') as AlertLevel | null
  const state = params.get('state') as AlertState | null
  return {
    view,
    level: level && LEVELS.includes(level) ? level : undefined,
    state: state && VIEW_STATES[view].includes(state) ? state : undefined,
    internetOnly: params.get('exposure') === 'internet',
    kevOnly: params.get('kev') === 'true',
    search: params.get('search') ?? '',
    page: positive(params.get('page'), Number.MAX_SAFE_INTEGER, 1),
    perPage: positive(params.get('per_page'), MAX_PER_PAGE, DEFAULT_PER_PAGE),
  }
}

/**
 * `base` with the list's parameters replaced by `q` (other parameters are
 * kept); default values are left out.
 */
export function writeListQuery(base: URLSearchParams, q: ListQuery): URLSearchParams {
  const next = new URLSearchParams(base)
  for (const k of KEYS) next.delete(k)
  if (q.view !== DEFAULT_VIEW) next.set('view', q.view)
  if (q.level) next.set('level', q.level)
  if (q.state) next.set('state', q.state)
  if (q.internetOnly) next.set('exposure', 'internet')
  if (q.kevOnly) next.set('kev', 'true')
  if (q.search) next.set('search', q.search)
  if (q.page > 1) next.set('page', String(q.page))
  if (q.perPage !== DEFAULT_PER_PAGE) next.set('per_page', String(q.perPage))
  return next
}
