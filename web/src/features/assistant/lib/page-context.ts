import { Permission, type PermissionString } from '@/lib/permissions/constants'
import type { AssistantPage } from '../types'
import { PAGE_FILTER_FIELDS } from './page-filter-fields'

const UUID = '[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}'

const RECORD_PAGES: readonly [RegExp, AssistantPage['type']][] = [
  [new RegExp(`^/findings/(${UUID})`, 'i'), 'finding'],
  [new RegExp(`^/pentest/findings/(${UUID})`, 'i'), 'finding'],
  [new RegExp(`^/assets/(${UUID})`, 'i'), 'asset'],
  [new RegExp(`^/campaigns/(${UUID})`, 'i'), 'campaign'],
  [new RegExp(`^/scans/(${UUID})`, 'i'), 'scan'],
  [/^\/vulnerabilities\/(CVE-\d{4}-\d{4,})/i, 'vulnerability'],
]

/**
 * The record a page shows. Only its type and id go to the assistant: it reads
 * the record itself, as the person.
 */
export function pageOf(pathname: string, search?: URLSearchParams): AssistantPage | undefined {
  for (const [re, type] of RECORD_PAGES) {
    const m = re.exec(pathname)
    if (m) return { type, id: type === 'vulnerability' ? m[1].toUpperCase() : m[1] }
  }
  // A sensor has no page of its own: its drawer is named in the address.
  const sensor = pathname === '/sensors' && search?.get('sensor')
  if (sensor && new RegExp(`^${UUID}$`, 'i').test(sensor)) return { type: 'sensor', id: sensor }
  return undefined
}

/** Pages with a first sentence and questions of their own. */
export type PageKey =
  | 'finding'
  | 'asset'
  | 'campaign'
  | 'vulnerability'
  | 'scan'
  | 'sensor'
  | 'findings'
  | 'assets'
  | 'scans'
  | 'sensors'
  | 'default'

const LIST_PAGES = ['findings', 'assets', 'scans', 'sensors'] as const

export function pageKeyOf(pathname: string, search?: URLSearchParams): PageKey {
  const page = pageOf(pathname, search)
  if (page) return page.type
  return LIST_PAGES.find((k) => pathname === `/${k}` || pathname.startsWith(`/${k}/`)) ?? 'default'
}

export interface PageFilter {
  /** The query string to send; empty when no filter may be. */
  query: string
  used: number
  /** Filters that hold text the person typed, or a saved view: not sent. */
  unused: number
}

const OPS = /_(?:not|gte|gt|lte|lt|null)$/
const NOT_A_FILTER = new Set([
  'page',
  'per_page',
  'sort',
  'tab',
  'id',
  'finding',
  'from',
  'group_by',
])

/** The findings list's filter, without anything the person typed. */
export function pageFilterOf(key: PageKey, search: URLSearchParams): PageFilter | undefined {
  if (key !== 'findings') return undefined
  const kept = new URLSearchParams()
  let unused = 0
  for (const [name, value] of search) {
    if (!value || NOT_A_FILTER.has(name)) continue
    if (PAGE_FILTER_FIELDS.includes(name) || PAGE_FILTER_FIELDS.includes(name.replace(OPS, '')))
      kept.append(name, value)
    else unused++
  }
  const used = [...kept.keys()].length
  return used + unused > 0 ? { query: kept.toString(), used, unused } : undefined
}

/**
 * Questions a person can press (i18n `assistant.suggest.<key>`), with the
 * permission their answer needs. No model picks them.
 */
export const SUGGESTION_NEEDS = {
  fixFirst: Permission.FindingsRead,
  overdue: Permission.FindingsRead,
  openCritical: Permission.FindingsRead,
  findingPriority: Permission.FindingsRead,
  findingOwner: Permission.FindingsRead,
  findingElsewhere: Permission.FindingsRead,
  assetOpen: Permission.FindingsRead,
  assetOwner: Permission.AssetsRead,
  assetCoverage: Permission.AssetsRead,
  assetsRisk: Permission.AssetsRead,
  assetsScope: Permission.ScopeRead,
  campaignOpen: Permission.PentestFindingsRead,
  campaignNext: Permission.PentestCampaignsRead,
  cveAffected: Permission.FindingsRead,
  cveFix: Permission.VulnerabilitiesRead,
  scanLast: Permission.ScansRead,
  scanNext: Permission.ScansRead,
  scansFailed: Permission.ScansRead,
  scansNext: Permission.ScansRead,
  sensorState: Permission.SensorsRead,
  sensorScans: Permission.ScansRead,
  sensorsOffline: Permission.SensorsRead,
  priorityHow: undefined,
  sensorAdd: undefined,
  assetImport: undefined,
} as const satisfies Record<string, PermissionString | undefined>

export type SuggestionKey = keyof typeof SUGGESTION_NEEDS

const ON_PAGE: Record<PageKey, readonly SuggestionKey[]> = {
  finding: ['findingPriority', 'findingOwner', 'findingElsewhere'],
  asset: ['assetOpen', 'assetOwner', 'assetCoverage'],
  campaign: ['campaignOpen', 'campaignNext'],
  vulnerability: ['cveAffected', 'cveFix'],
  scan: ['scanLast', 'scanNext'],
  scans: ['scansFailed', 'scansNext'],
  sensor: ['sensorState', 'sensorScans', 'sensorAdd'],
  sensors: ['sensorsOffline', 'sensorAdd'],
  assets: ['assetsRisk', 'assetsScope', 'assetImport'],
  findings: ['fixFirst', 'overdue', 'openCritical'],
  default: ['fixFirst', 'overdue', 'assetsRisk'],
}

/** About the product: the answer needs no permission. */
const PRODUCT: readonly SuggestionKey[] = ['priorityHow', 'sensorAdd', 'assetImport']
const MIN = 3
const MAX = 4

/** Three or four questions for a page that the person can have answered. */
export function suggestionsFor(
  page: PageKey,
  can: (permission: PermissionString) => boolean
): readonly SuggestionKey[] {
  const open = (k: SuggestionKey) => {
    const need = SUGGESTION_NEEDS[k]
    return !need || can(need)
  }
  const out = ON_PAGE[page].filter(open).slice(0, MAX)
  for (const k of PRODUCT) if (out.length < MIN && !out.includes(k)) out.push(k)
  return out
}

/** What a question is about: the page the window was opened on. */
export interface About {
  /** One record or one list; the filter of a list may change within it. */
  place: string
  page: PageKey
  record?: AssistantPage
  filter?: PageFilter
  /** The record's name as the page shows it. For the person only, never sent. */
  name?: string
}

/** One record, wherever the person has it open. */
export const aboutRecord = (record: AssistantPage): About => ({
  place: `${record.type}/${record.id}`,
  page: record.type,
  record,
})

export function aboutOf(pathname: string, search: URLSearchParams): About {
  const record = pageOf(pathname, search)
  if (record) return aboutRecord(record)
  const page = pageKeyOf(pathname, search)
  return { place: pathname, page, filter: pageFilterOf(page, search) }
}

/** Whether a page has anything that could go with a question. */
export const hasContext = (a: About | null): a is About => !!a && !!(a.record || a.filter)
