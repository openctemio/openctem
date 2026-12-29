/**
 * URL <-> filter-state codec for the unified All-Assets inventory.
 *
 * Every filter lives in the query string so an inventory view is deep-linkable
 * and shareable (scoped to the viewer's own tenant + permissions — the URL
 * carries the *filter*, never data). Reading the URL on load fully restores the
 * filter state; writing replaces the URL without a history push so the back
 * button still leaves the page rather than unwinding each keystroke.
 *
 * Saved views (persisting a named filter set server-side) are intentionally out
 * of scope here — that is a v2 concern.
 */

import {
  OUT_OF_SCOPE_PARAM,
  outOfScopeView,
  type OutOfScopeView,
} from '@/features/shared/lib/out-of-scope'
import type { SortingState } from '@tanstack/react-table'
import { isPropertyKey } from '@/features/asset-types/lib/property-schema'
import { ASSET_LENSES, type AssetLens } from '@/features/asset-types/registry.generated'
import type { AssetSearchFilters } from '../hooks/use-assets'
import { isCoverageCause } from './coverage-cause'
import { isInventoryHealthGap } from './inventory-health'
import { isOwnerConfirmationState } from './owner-confirmation'
import { TABS_LENS, tabById, tabFromTypes } from './inventory-tabs'
import type { AssetType, Criticality, ExposureLevel, AssetScope } from '../types/asset.types'
import { DEFAULT_TABLE_PAGE_SIZE } from '@/lib/page-size-options'

/** The subset of AssetSearchFilters the inventory page drives + syncs to the URL. */
export type InventoryFilters = Pick<
  AssetSearchFilters,
  | 'search'
  | 'types'
  | 'minRiskScore'
  | 'subType'
  | 'propertiesFilter'
  | 'criticalities'
  | 'statuses'
  | 'scopes'
  | 'exposures'
  | 'tags'
  | 'tagsMode'
  | 'excludeTags'
  | 'dataClassifications'
  | 'environments'
  | 'providers'
  | 'businessUnitIds'
  | 'hasOwner'
  | 'isControlPlane'
  | 'isInternetFacing'
  | 'isCrownJewel'
  | 'isPrimary'
  | 'programAssets'
  | 'freshness'
  | 'resolution'
  | 'coverage'
  | 'coverageCause'
  | 'health'
  | 'ownerConfirmation'
  | 'ownedBy'
  | 'technologies'
  | 'technologyCategories'
  | 'technologyVersion'
  | 'hasFindings'
  | 'lastSeenBefore'
  | 'lastSeenAfter'
  | 'expiresBefore'
  | 'expiresAfter'
  | 'attribution'
  | 'scopeStatus'
  | 'monitoringState'
  | 'liveness'
  | 'discoveredBy'
  | 'firstSeenAfter'
  | 'firstSeenBefore'
  | 'sort'
  | 'page'
  | 'pageSize'
> & {
  /** One registry lens (`?lens=code`): every type of it, aliases included. */
  lens?: AssetLens
  /** The open type tab of the External surface lens (`?tab=ip_address`): a locked type condition. */
  tab?: string
  /** A filter chips cannot show (`?fq=`): the query text, run through the filter document. */
  advanced?: string
  /**
   * Filters the page has no control for, kept under the API's own names (`ip`,
   * `network`, `port_gte`...): the query text and the Network column write them.
   */
  extra?: Record<string, string>
  /** The list is grouped (`?group=network`). */
  group?: 'network'
  /** The open saved view (`?view=<id>`). */
  view?: string
  /** Assets out of scope: left out unless this says otherwise (`?out_of_scope=`). */
  outOfScope?: Exclude<OutOfScopeView, 'exclude'>
  /** The search field is in Query mode (`?mode=query`; Basic when absent). */
  queryMode?: boolean
}

/** The risk score from which an asset counts as high risk (the API's high_risk_count). */
export const HIGH_RISK_SCORE = 70

const LENS_PARAM = 'lens'
const TAB_PARAM = 'tab'
const FQ_PARAM = 'fq'
const GROUP_PARAM = 'group'
const VIEW_PARAM = 'view'
/** The search field's mode (the shared MODE_PARAM of features/query). */
const MODE_PARAM = 'mode'
const UUID_RE = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i

/**
 * The list parameters, under the API's own names, that the page has no control
 * for. The URL carries them as they are and the list sends them as they are;
 * anything else in the URL is not a filter of this page. `_not`, `_gte`, `_lte`,
 * `_gt` and `_lt` follow the registry's naming.
 */
const EXTRA_FIELDS = new Set([
  'id',
  'name',
  'name_contains',
  'name_not',
  'type_not',
  'sub_type_not',
  'criticality_not',
  'status_not',
  'scope_not',
  'exposure_not',
  'environment_not',
  'data_classification_not',
  'discovery_source',
  'discovery_source_not',
  'provider_not',
  'lens_not',
  'sync_status',
  'sync_status_not',
  'technology_not',
  'attribution_not',
  'owner',
  'asset_group',
  'under',
  'domain',
  'domain_not',
  'ip',
  'network',
  'port',
  'port_not',
  'service',
  'service_not',
  'covered_by',
  'discovery_technique',
  'risk_score_lte',
  'risk_score_gt',
  'risk_score_lt',
  'first_seen_gte',
  'first_seen_lte',
  'first_seen_gt',
  'first_seen_lt',
  'discovered_at_gte',
  'discovered_at_lte',
  'discovered_at_gt',
  'discovered_at_lt',
  'created_at_gt',
  'created_at_lt',
  'updated_at_gte',
  'updated_at_lte',
  'updated_at_gt',
  'updated_at_lt',
  'last_synced_gte',
  'last_synced_lte',
  'last_synced_gt',
  'last_synced_lt',
  'last_seen_gt',
  'last_seen_lt',
  'finding_count',
  'finding_count_gte',
  'finding_count_lte',
  'finding_count_gt',
  'finding_count_lt',
  'port_gte',
  'port_lte',
  'port_gt',
  'port_lt',
  'expires_gte',
  'expires_lte',
  'confidence_gte',
  'confidence_lte',
  'confidence_gt',
  'confidence_lt',
])

/** Whether a URL param is one of the page's pass-through list filters. */
export function isExtraParam(key: string): boolean {
  return EXTRA_FIELDS.has(key)
}
const TAGS_MODE_PARAM = 'tags_mode'
const MIN_RISK_PARAM = 'min_risk_score'
/** coverage=covered|uncovered (the dashboard's Discovery stage opens uncovered). */
const COVERAGE_PARAM = 'coverage'
/** coverage_cause=<cause>: the uncovered assets of one cause (the dashboard's coverage causes). */
const COVERAGE_CAUSE_PARAM = 'coverage_cause'
/** health=missing_details|missing_link: an inventory health gap (Needs attention). */
const HEALTH_PARAM = 'health'
/** owner_confirmation=due|disputed|open: owner confirmations waiting (Needs attention). */
const OWNER_CONFIRMATION_PARAM = 'owner_confirmation'
/** owned_by=me: the signed-in person's own assets (the Mine view); "me" is the only value. */
const OWNED_BY_PARAM = 'owned_by'
/** technology_version: kept when present and empty (the unknown version). */
const TECHNOLOGY_VERSION_PARAM = 'technology_version'

function isLens(v: string): v is AssetLens {
  return ASSET_LENSES.some((l) => l.id === v)
}

// Array-valued filter keys and their URL param names.
const ARRAY_PARAMS = {
  types: 'types',
  criticalities: 'criticalities',
  statuses: 'statuses',
  scopes: 'scopes',
  exposures: 'exposures',
  tags: 'tags',
  excludeTags: 'exclude_tags',
  dataClassifications: 'data_classifications',
  environments: 'environments',
  providers: 'providers',
  businessUnitIds: 'business_unit_ids',
  attribution: 'attribution',
  scopeStatus: 'scope_status',
  monitoringState: 'monitoring_state',
  liveness: 'liveness',
  discoveredBy: 'discovered_by',
  technologies: 'technology',
  technologyCategories: 'technology_category',
} as const

// Boolean-valued filter keys and their URL param names.
const BOOL_PARAMS = {
  hasOwner: 'has_owner',
  isControlPlane: 'is_control_plane',
  isInternetFacing: 'internet_facing',
  isCrownJewel: 'is_crown_jewel',
  isPrimary: 'primary',
  hasFindings: 'has_findings',
} as const

// String-valued filter keys and their URL param names.
const STRING_PARAMS = {
  search: 'q',
  subType: 'sub_type',
  sort: 'sort',
  lastSeenBefore: 'last_seen_before',
  lastSeenAfter: 'last_seen_after',
  expiresBefore: 'expires_before',
  expiresAfter: 'expires_after',
  programAssets: 'program_assets',
  freshness: 'freshness',
  resolution: 'resolution',
  firstSeenAfter: 'first_seen_after',
  firstSeenBefore: 'first_seen_before',
} as const

type ArrayKey = keyof typeof ARRAY_PARAMS
type BoolKey = keyof typeof BOOL_PARAMS
type StringKey = keyof typeof STRING_PARAMS

/** Parse the current URLSearchParams into an InventoryFilters object. */
export function parseInventoryFilters(sp: URLSearchParams): InventoryFilters {
  const out: InventoryFilters = {}

  for (const key of Object.keys(ARRAY_PARAMS) as ArrayKey[]) {
    const raw = sp.get(ARRAY_PARAMS[key])
    if (raw) {
      const vals = raw
        .split(',')
        .map((v) => v.trim())
        .filter(Boolean)
      if (vals.length > 0) {
        // The filter fields are typed string[] under different unions; a single
        // cast at the boundary keeps the codec generic without per-key noise.
        ;(out as Record<string, unknown>)[key] = vals
      }
    }
  }

  for (const key of Object.keys(BOOL_PARAMS) as BoolKey[]) {
    const raw = sp.get(BOOL_PARAMS[key])
    if (raw === 'true') out[key] = true
    else if (raw === 'false') out[key] = false
  }

  for (const key of Object.keys(STRING_PARAMS) as StringKey[]) {
    const raw = sp.get(STRING_PARAMS[key])
    if (raw) out[key] = raw
  }

  const props = parsePropertiesParam(sp.get(PROPERTIES_PARAM))
  if (props) out.propertiesFilter = props

  // An unknown lens would only ever match nothing: drop it.
  const lens = sp.get(LENS_PARAM)
  if (lens && isLens(lens)) out.lens = lens
  // The External surface lens splits by type: ?tab=, or an old single-type link.
  if (out.lens === TABS_LENS) {
    const tab = tabById(sp.get(TAB_PARAM)) ?? tabFromTypes(out.types, out.subType)
    if (tab) {
      out.tab = tab.id
      delete out.types
      delete out.subType
    }
  }
  const fq = sp.get(FQ_PARAM)
  if (fq) out.advanced = fq
  if (sp.get(GROUP_PARAM) === 'network') out.group = 'network'
  const view = sp.get(VIEW_PARAM)
  if (view && UUID_RE.test(view)) out.view = view
  if (sp.get(MODE_PARAM) === 'query') out.queryMode = true
  sp.forEach((value, key) => {
    if (value !== '' && isExtraParam(key)) (out.extra ??= {})[key] = value
  })
  const scopeView = outOfScopeView(sp)
  if (scopeView !== 'exclude') out.outOfScope = scopeView
  // "any" is the default and never written; anything else is ignored.
  if (sp.get(TAGS_MODE_PARAM) === 'all') out.tagsMode = 'all'
  const minRisk = Number(sp.get(MIN_RISK_PARAM))
  if (sp.get(MIN_RISK_PARAM) && Number.isInteger(minRisk) && minRisk >= 0 && minRisk <= 100) {
    out.minRiskScore = minRisk
  }

  const coverage = sp.get(COVERAGE_PARAM)
  if (coverage === 'covered' || coverage === 'uncovered') out.coverage = coverage
  const cause = sp.get(COVERAGE_CAUSE_PARAM)
  if (isCoverageCause(cause)) out.coverageCause = cause
  const health = sp.get(HEALTH_PARAM)
  if (isInventoryHealthGap(health)) out.health = health
  const ownerConfirmation = sp.get(OWNER_CONFIRMATION_PARAM)
  if (isOwnerConfirmationState(ownerConfirmation)) out.ownerConfirmation = ownerConfirmation
  if (sp.get(OWNED_BY_PARAM) === 'me') out.ownedBy = 'me'
  const techVersion = sp.get(TECHNOLOGY_VERSION_PARAM)
  if (techVersion !== null && out.technologies?.length) out.technologyVersion = techVersion.trim()

  const page = Number(sp.get('page'))
  if (Number.isFinite(page) && page > 0) out.page = page
  const perPage = Number(sp.get('per_page'))
  if (Number.isFinite(perPage) && perPage > 0) out.pageSize = perPage

  return out
}

/** Serialize InventoryFilters back into a URLSearchParams (stable key order). */
export function serializeInventoryFilters(f: InventoryFilters): URLSearchParams {
  const sp = new URLSearchParams()

  for (const key of Object.keys(ARRAY_PARAMS) as ArrayKey[]) {
    const vals = f[key] as string[] | undefined
    if (vals && vals.length > 0) sp.set(ARRAY_PARAMS[key], vals.join(','))
  }
  for (const key of Object.keys(BOOL_PARAMS) as BoolKey[]) {
    const v = f[key]
    if (v !== undefined) sp.set(BOOL_PARAMS[key], String(v))
  }
  for (const key of Object.keys(STRING_PARAMS) as StringKey[]) {
    const v = f[key]
    if (v) sp.set(STRING_PARAMS[key], v)
  }
  const props = serializePropertiesParam(f.propertiesFilter)
  if (props) sp.set(PROPERTIES_PARAM, props)
  if (f.lens) sp.set(LENS_PARAM, f.lens)
  if (f.lens === TABS_LENS && f.tab) sp.set(TAB_PARAM, f.tab)
  if (f.advanced) sp.set(FQ_PARAM, f.advanced)
  if (f.group) sp.set(GROUP_PARAM, f.group)
  if (f.view) sp.set(VIEW_PARAM, f.view)
  if (f.queryMode) sp.set(MODE_PARAM, 'query')
  for (const key of Object.keys(f.extra ?? {}).sort()) {
    if (isExtraParam(key) && f.extra?.[key]) sp.set(key, f.extra[key])
  }
  if (f.outOfScope) sp.set(OUT_OF_SCOPE_PARAM, f.outOfScope)
  if (f.tagsMode === 'all' && f.tags?.length) sp.set(TAGS_MODE_PARAM, 'all')
  if (f.minRiskScore !== undefined) sp.set(MIN_RISK_PARAM, String(f.minRiskScore))
  if (f.coverage) sp.set(COVERAGE_PARAM, f.coverage)
  if (f.coverageCause) sp.set(COVERAGE_CAUSE_PARAM, f.coverageCause)
  if (f.health) sp.set(HEALTH_PARAM, f.health)
  if (f.ownerConfirmation) sp.set(OWNER_CONFIRMATION_PARAM, f.ownerConfirmation)
  if (f.ownedBy === 'me') sp.set(OWNED_BY_PARAM, 'me')
  if (f.technologyVersion !== undefined && f.technologies?.length)
    sp.set(TECHNOLOGY_VERSION_PARAM, f.technologyVersion)
  if (f.page && f.page > 1) sp.set('page', String(f.page))
  if (f.pageSize && f.pageSize !== DEFAULT_PAGE_SIZE) sp.set('per_page', String(f.pageSize))

  return sp
}

/**
 * Attribute filters, as the API takes them: `properties=key:value,key:value`
 * (repeat a key for OR). Only schema keys are kept: a key outside the
 * registry can never match and is dropped from the URL.
 */
export const PROPERTIES_PARAM = 'properties'

function parsePropertiesParam(raw: string | null): Record<string, string[]> | undefined {
  if (!raw) return undefined
  const out: Record<string, string[]> = {}
  for (const pair of raw.split(',')) {
    const i = pair.indexOf(':')
    if (i <= 0) continue
    const key = pair.slice(0, i).trim()
    const value = pair.slice(i + 1).trim()
    if (!value || !isPropertyKey(key)) continue
    const list = (out[key] ??= [])
    if (!list.includes(value)) list.push(value)
  }
  return Object.keys(out).length > 0 ? out : undefined
}

function serializePropertiesParam(p: Record<string, string[]> | undefined): string | undefined {
  if (!p) return undefined
  const parts: string[] = []
  for (const key of Object.keys(p).sort()) {
    for (const v of p[key] ?? []) parts.push(`${key}:${v}`)
  }
  return parts.length > 0 ? parts.join(',') : undefined
}

/** The filter with one attribute value toggled (a key with no value left is removed). */
export function togglePropertyFilter(
  f: InventoryFilters,
  key: string,
  value: string
): InventoryFilters {
  const current = { ...(f.propertiesFilter ?? {}) }
  const values = current[key] ?? []
  const next = values.includes(value) ? values.filter((v) => v !== value) : [...values, value]
  if (next.length > 0) current[key] = next
  else delete current[key]
  return {
    ...f,
    propertiesFilter: Object.keys(current).length > 0 ? current : undefined,
    page: 1,
  }
}

/**
 * The filter with one tag toggled in the include list. A tag that was
 * excluded becomes included (one tag is never both). Match mode is kept
 * while two or more tags remain.
 */
export function toggleIncludedTag(f: InventoryFilters, tag: string): InventoryFilters {
  const tags = f.tags ?? []
  const next = tags.includes(tag) ? tags.filter((t) => t !== tag) : [...tags, tag]
  const excluded = (f.excludeTags ?? []).filter((t) => t !== tag)
  return {
    ...f,
    tags: next.length > 0 ? next : undefined,
    tagsMode: next.length > 0 ? f.tagsMode : undefined,
    excludeTags: excluded.length > 0 ? excluded : undefined,
    page: 1,
  }
}

/** The filter with one tag toggled in the exclude list (removed from the include list). */
export function toggleExcludedTag(f: InventoryFilters, tag: string): InventoryFilters {
  const excluded = f.excludeTags ?? []
  const next = excluded.includes(tag) ? excluded.filter((t) => t !== tag) : [...excluded, tag]
  const tags = (f.tags ?? []).filter((t) => t !== tag)
  return {
    ...f,
    tags: tags.length > 0 ? tags : undefined,
    tagsMode: tags.length > 0 ? f.tagsMode : undefined,
    excludeTags: next.length > 0 ? next : undefined,
    page: 1,
  }
}

/**
 * Attribution values the inventory offers (RFC-036). With none selected the
 * inventory shows every asset in it (the API alias `approved`): confirmed
 * (including assets with no attribution record), discovered (found by
 * discovery, passive only until a scope entry covers it; RFC-054 §15),
 * dependency and monitor only. Names awaiting review and rejected names are
 * hidden until asked for.
 */
export const ATTRIBUTION_FILTER_VALUES = [
  'confirmed',
  'discovered',
  'unknown',
  'needs_review',
  'candidate',
  'dependency',
  'monitor_only',
  'rejected',
  'provider_address',
] as const

/**
 * Scope statuses the inventory filters by (RFC-054 §15): an active entry
 * covers it; no entry covers it (passive only); an exclusion matches or it
 * was marked not ours; a private or internal name (scan zones govern it).
 */
export const SCOPE_STATUS_VALUES = ['in_scope', 'not_covered', 'excluded', 'internal'] as const

/** The attribution rules an asset can be filtered by ("discovered by"). */
export const DISCOVERED_BY_VALUES = [
  'fqdn_under_verified_root',
  'fqdn_under_asserted_root',
  'tenant_scanned',
  'tenant_scan_discovered',
  'matches_scope_target',
  'certificate_san',
] as const

/** What the inventory asks the API for when no attribution is selected. */
export const DEFAULT_ATTRIBUTION = ['approved']

/** The names that wait for a review decision, which that default leaves out. */
export const WAITING_ATTRIBUTION = ['unconfirmed']

/** The attribution query for the current filters. */
export function attributionQuery(f: InventoryFilters): string[] {
  if (f.attribution?.length) return f.attribution
  // Assets marked not yours are out of scope too: asking for those shows them.
  return f.outOfScope ? [...DEFAULT_ATTRIBUTION, 'rejected'] : DEFAULT_ATTRIBUTION
}

/**
 * What the inventory lists when no status is selected: archived assets leave
 * the default list (archive is how an asset with findings is put away, its
 * findings kept). Selecting the Archived status lists them again.
 */
export const DEFAULT_STATUSES: NonNullable<InventoryFilters['statuses']> = ['active', 'inactive']

/** The status query for the current filters. */
export function statusQuery(f: InventoryFilters): NonNullable<InventoryFilters['statuses']> {
  if (f.statuses?.length) return f.statuses
  // Archived assets are out of scope too: asking for those shows them.
  return f.outOfScope ? [...DEFAULT_STATUSES, 'archived'] : DEFAULT_STATUSES
}

/** The default every list shares (25). */
export const DEFAULT_PAGE_SIZE = DEFAULT_TABLE_PAGE_SIZE

/** True when no filter (other than pagination/sort) is active. */
export function isInventoryFilterEmpty(f: InventoryFilters): boolean {
  const arraysEmpty = (Object.keys(ARRAY_PARAMS) as ArrayKey[]).every(
    (k) => !(f[k] as string[] | undefined)?.length
  )
  const boolsEmpty = (Object.keys(BOOL_PARAMS) as BoolKey[]).every((k) => f[k] === undefined)
  return (
    arraysEmpty &&
    boolsEmpty &&
    !f.search &&
    !f.subType &&
    !f.lens &&
    f.minRiskScore === undefined &&
    !f.propertiesFilter &&
    !f.lastSeenBefore &&
    !f.lastSeenAfter &&
    !f.expiresBefore &&
    !f.expiresAfter &&
    !f.advanced &&
    !Object.keys(f.extra ?? {}).length
  )
}

/** Count of active filter dimensions (for the "N filters" affordance). */
export function countActiveFilters(f: InventoryFilters): number {
  let n = 0
  for (const k of Object.keys(ARRAY_PARAMS) as ArrayKey[]) {
    n += (f[k] as string[] | undefined)?.length ?? 0
  }
  for (const k of Object.keys(BOOL_PARAMS) as BoolKey[]) {
    if (f[k] !== undefined) n += 1
  }
  if (f.search) n += 1
  if (f.subType) n += 1
  if (f.lens) n += 1
  if (f.minRiskScore !== undefined) n += 1
  if (f.coverage) n += 1
  if (f.coverageCause) n += 1
  if (f.health) n += 1
  if (f.ownerConfirmation) n += 1
  if (f.ownedBy) n += 1
  for (const values of Object.values(f.propertiesFilter ?? {})) n += values.length
  if (f.lastSeenBefore || f.lastSeenAfter) n += 1
  if (f.expiresBefore || f.expiresAfter) n += 1
  if (f.advanced) n += 1
  n += Object.keys(f.extra ?? {}).length
  return n
}

/**
 * Inventory table column id → API sort field (asset AllowedSortFields). A
 * column absent here is not sortable. The URL keeps the API form ("-risk_score"),
 * so links made before the columns were renamed still sort the same way.
 */
export const SORT_FIELDS: Record<string, string> = {
  name: 'name',
  type: 'type',
  criticality: 'criticality',
  exposure: 'exposure',
  risk: 'risk_score',
  findings: 'finding_count',
  last_seen: 'last_seen',
}

/** URL sort ("-risk_score") → table sorting state. Unknown fields are ignored. */
export function sortToSorting(sort?: string): SortingState {
  if (!sort) return []
  const desc = sort.startsWith('-')
  const field = desc ? sort.slice(1) : sort
  const id = Object.keys(SORT_FIELDS).find((k) => SORT_FIELDS[k] === field)
  return id ? [{ id, desc }] : []
}

/** Table sorting state → URL sort, or undefined when unsorted / not sortable. */
export function sortingToSort(sorting: SortingState): string | undefined {
  const first = sorting[0]
  const field = first ? SORT_FIELDS[first.id] : undefined
  if (!first || !field) return undefined
  return first.desc ? `-${field}` : field
}

// Re-exported so consumers building typed multi-selects don't re-derive them.
export type { AssetType, Criticality, ExposureLevel, AssetScope }

/** Whether the filter itself asks for assets out of scope (the API then lists them). */
export function asksForOutOfScope(f: InventoryFilters): boolean {
  return Boolean(
    f.scopeStatus?.includes('excluded') ||
    f.monitoringState?.some((s) => s === 'out_of_scope' || s === 'irrelevant') ||
    f.extra?.id
  )
}
